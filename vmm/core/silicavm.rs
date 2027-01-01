// SPDX-License-Identifier: GPL-3.0-only

//! SilicaVM stealth platform bridge for `crosvm` (`aarch64`).
//!
//! Attaches reusable Rust hardware models from `hw-models/` directly onto
//! `crosvm`'s `mmio_bus` (including real GuestMemory DMA + GICv3 SPI interrupts
//! for UFSHCI 4.0) and sanitizes/merges the guest Flattened Device Tree via
//! `stealth-fdt` before it is written into guest memory.
//!
//! Controlled via environment variables (keeping upstream `crosvm` patches minimal):
//!   - `SILICAVM_PLATFORM=qcom-sm8750` : Enables SM8750 MMIO models + stealth FDT pass.
//!   - `SILICAVM_STEALTH_DTB=<path>`   : Optional authentic OEM DTB to merge with live runtime FDT.
//!   - `SILICAVM_UFS_LUN0=<path>`      : Optional raw 4K-sector GPT disk image backing UFS LUN 0.
//!   - `SILICAVM_UART_LOG=<path>`      : Optional file capturing Qualcomm GENI UART TX bytes.
//!   - `SILICAVM_BRINGUP_CONSOLE=1`    : Optional Phase-1 bring-up flag preserving PL011 SBSA UART.
//!   - `SILICAVM_SERIAL=<string>`      : Optional synthetic `androidboot.serialno` override.
//!   - `SILICAVM_UFS_SERIAL=<hex>`     : Optional custom UFS LUN serial hex override.
//!   - `SILICAVM_WIFI_MAC=<mac>`       : Optional custom Wi-Fi MAC (`xx:xx:xx:xx:xx:xx`).
//!   - `SILICAVM_BT_MAC=<mac>`         : Optional custom Bluetooth MAC (`xx:xx:xx:xx:xx:xx`).
//!   - `SILICAVM_IMEI=<15 digits>`     : Optional custom Luhn-valid synthetic IMEI (Slot 1).
//!   - `SILICAVM_IMEI2=<15 digits>`    : Optional custom Luhn-valid synthetic IMEI (Slot 2).
//!   - `SILICAVM_ANDROID_ID=<16 hex>`  : Optional custom 64-bit synthetic Android ID.
//!   - `SILICAVM_DRM_ID=<32 hex>`      : Optional custom 128-bit synthetic DRM device ID.
//!   - `SILICAVM_OEM=<sony|samsung>`   : OEM prefix used with `SILICAVM_SEED`.
//!   - `SILICAVM_SEED=<u64>`           : Deterministic synthetic identity seed.

use std::collections::HashMap;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Weak;
use std::time::Instant;

use adreno_kgsl_proxy::mmio::SM8750_KGSL_MMIO_BASE;
use adreno_kgsl_proxy::Adreno830MmioProxy;
use adreno_kgsl_proxy::DisplayConnectorSummary;
use adreno_kgsl_proxy::DumbFramebuffer;
use adreno_kgsl_proxy::HostDrmDisplay;
use adreno_kgsl_proxy::HostKgslContextMirror;
use adreno_kgsl_proxy::HostKgslDevice;
use adreno_kgsl_proxy::PendingGmuCmd;
use base::AsRawDescriptor;
use core_bus::AccessWidth;
use core_bus::MmioDevice;
use devices::Bus;
use devices::BusAccessInfo;
use devices::BusDevice;
use devices::CrosvmDeviceId;
use devices::DeviceId;
use devices::IrqChip;
use devices::IrqEdgeEvent;
use devices::IrqEventSource;
use devices::IrqLevelEvent;
use devices::Suspendable;
use qcom_sm8750::build_gpr_packet;
use qcom_sm8750::build_gpr_rd_done_v2;
use qcom_sm8750::build_gpr_wr_done_v2;
use qcom_sm8750::build_sm8750_cmd_db_image;
use qcom_sm8750::build_sm8750_smem_image;
use qcom_sm8750::spawn_host_button_bridge;
use qcom_sm8750::spawn_host_touch_bridge;
use qcom_sm8750::wake_host_touchscreen;
use qcom_sm8750::AtmelMxtTouch;
use qcom_sm8750::CaptureRequest;
use qcom_sm8750::GeniDmaOp;
use qcom_sm8750::GlinkQrtrSensorHub;
use qcom_sm8750::GprAudioEvent;
use qcom_sm8750::HostAudioBridge;
use qcom_sm8750::HostButton;
use qcom_sm8750::HostSensorBridge;
use qcom_sm8750::HostSensorSample;
use qcom_sm8750::PlaybackSubmission;
use qcom_sm8750::Sm8750BtGeniUart;
use qcom_sm8750::Sm8750GeniI2c;
use qcom_sm8750::Sm8750GeniUart;
use qcom_sm8750::Sm8750Ipcc;
use qcom_sm8750::Sm8750QupWrapper;
use qcom_sm8750::Sm8750XhciNet;
use qcom_sm8750::IPCC_CLIENT_LPASS;
use qcom_sm8750::IPCC_SIGNAL_GLINK;
use qcom_sm8750::SM8750_ADSP_GLINK_DESC_PA;
use qcom_sm8750::SM8750_ADSP_GLINK_RX_FIFO_PA;
use qcom_sm8750::SM8750_ADSP_GLINK_TX_FIFO_PA;
use qcom_sm8750::SM8750_BT_UART_BASE;
use qcom_sm8750::SM8750_GENI_I2C0_BASE;
use qcom_sm8750::SM8750_GENI_I2C0_SIZE;
use qcom_sm8750::SM8750_IPCC_BASE;
use qcom_sm8750::SM8750_IPCC_SIZE;
use qcom_sm8750::SM8750_QUPV3_1_BASE;
use qcom_sm8750::SM8750_QUPV3_1_SIZE;
use qcom_sm8750::SM8750_XHCI_BASE;
use qcom_sm8750::SMEM_ADSP_GLINK_FIFO_SIZE;
use qcom_sm8750::Sm8750IceEngine;
use qcom_sm8750::Sm8750Llcc;
use qcom_sm8750::Sm8750MdssSde;
use qcom_sm8750::Sm8750RpmhStub;
use qcom_sm8750::Sm8750SmmuV500;
use qcom_sm8750::SmmuSharedState;
use qcom_sm8750::Sm8750TcsrMutex;
use qcom_sm8750::Sm8750ThermalStub;
use qcom_sm8750::Sm8750UfsIceStub;
use qcom_sm8750::Sm8750UfsPhyStub;
use qcom_sm8750::Sm8750WlanPeach;
use qcom_sm8750::WlanMmioRegion;
use qcom_sm8750::SM8750_PCIE0_BAR0_BASE;
use qcom_sm8750::SM8750_PCIE0_BAR0_SIZE;
use qcom_sm8750::SM8750_PCIE0_CONF_BASE;
use qcom_sm8750::SM8750_PCIE0_CONF_SIZE;
use qcom_sm8750::SM8750_PCIE0_DMCORE_BASE;
use qcom_sm8750::SM8750_PCIE0_DMCORE_SIZE;
use qcom_sm8750::SM8750_PCIE0_IATU_BASE;
use qcom_sm8750::SM8750_PCIE0_IATU_SIZE;
use qcom_sm8750::SM8750_PCIE0_MSI_VECTORS;
use qcom_sm8750::SM8750_PCIE0_PARF_BASE;
use qcom_sm8750::SM8750_PCIE0_PARF_SIZE;
use qcom_sm8750::SM8750_PCIE0_PHY_BASE;
use qcom_sm8750::SM8750_PCIE0_PHY_SIZE;
use qcom_sm8750::SM8750_PCIE0_CRM_BASE;
use qcom_sm8750::SM8750_PCIE0_CRM_SIZE;
use qcom_sm8750::SM8750_PCIE0_SM_BASE;
use qcom_sm8750::SM8750_PCIE0_SM_SIZE;
use qcom_sm8750::GENI_SMC_MAILBOX_OFFSET;
use qcom_sm8750::SM8750_APPS_SMMU_BASE;
use qcom_sm8750::SM8750_APPS_SMMU_SIZE;
use qcom_sm8750::SM8750_CMD_DB_GUEST_ADDR;
use qcom_sm8750::SM8750_KGSL_SMMU_BASE;
use qcom_sm8750::SM8750_KGSL_SMMU_SIZE;
use qcom_sm8750::SM8750_LLCC_BASES;
use qcom_sm8750::SM8750_LLCC_WINDOW_SIZE;
use qcom_sm8750::SM8750_MDSS_BASE;
use qcom_sm8750::SM8750_MDSS_SIZE;
use qcom_sm8750::SM8750_SMEM_GUEST_ADDR;
use qcom_sm8750::SM8750_TCSR_MUTEX_BASE;
use qcom_sm8750::UfsLun;
use qcom_sm8750::SM8750_UFS_PHY_MMIO_BASE;
use resources::SystemAllocator;
use security::SyntheticIdentity;
use snapshot::AnySnapshot;
use stealth_fdt::FdtBlob;
use stealth_fdt::StealthConfig;
use stealth_fdt::DEFAULT_FORBIDDEN_MARKERS;
use sync::Mutex;
use vm_memory::GuestAddress;
use vm_memory::GuestMemory;

/// Marker string embedded in the compiled `crosvm` binary for runtime pre-flight verification.
#[used]
#[no_mangle]
pub static SILICAVM_BUILD_SIGNATURE: &[u8] = b"SILICAVM_STEALTH_PLATFORM=qcom-sm8750\0";

/// Real SM8750 (`Sun v2`) MMIO base addresses verified against OEM `vendor_boot` DTB.
const SM8750_GENI_UART_BASE: u64 = 0x00a9_c000;
const SM8750_RPMH_APPS_RSC_BASE: u64 = 0x1650_0000;
const SM8750_RPMH_APPS_RSC_SIZE: u64 = 0x0003_0000;
const SM8750_TSENS0_BASE: u64 = 0x0c22_8000;
const SM8750_TSENS1_BASE: u64 = 0x0c22_9000;
const SM8750_UFSHC_BASE: u64 = 0x01d8_4000;
/// Auxiliary SM8750 UFS register windows: `ice` (0x1d88000..0x1da0000),
/// `mcq_vs` (0x1da4000..0x1da4010), and `mcq_sqd` (0x1da5000..0x1da7000).
const SM8750_UFS_AUX_BASE: u64 = 0x01d8_8000;
const SM8750_UFS_AUX_SIZE: u64 = 0x0001_f000;
const SM8750_MSM_IMEM_BASE: u64 = 0x1468_0000;
const SM8750_MSM_IMEM_SIZE: u64 = 0x1000;
const SM8750_SUN_TLMM_BASE: u64 = 0x0f00_0000;
const SM8750_SUN_TLMM_SIZE: u64 = 0x0020_2000;

/// Offset of `UTRLDBR` (UTP Transfer Request List Door Bell Register) in UFSHCI.
const UFSHCI_REG_IS: u64 = 0x20;
const UFSHCI_REG_UTRLDBR: u64 = 0x58;
const UFSHCI_REG_UICCMD: u64 = 0x90;
const UFSHCI_REG_UTMRLDBR: u64 = 0x78;

static ALLOCATED_UFS_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_UART_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_KGSL_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_GMU_HFI_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_GMU_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_SMMU_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_SMMU_CTX_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_APPS_SMMU_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_APPS_SMMU_CTX_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_MDSS_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_TLMM_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_I2C0_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_IPCC_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_XHCI_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_BT_UART_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_PCIE0_MSI_SPIS: [AtomicU32; SM8750_PCIE0_MSI_VECTORS] = [
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
];
static SMC_BRIDGE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Default ARM64 GKI 6.6 (39-bit VA) `FIX_EARLYCON_MEM_BASE` constant virtual address.
/// Auto-verified against the loaded kernel Image's `earlycon_map` sequence before patching.
const DEFAULT_FIX_EARLYCON_MEM_BASE: u64 = 0xffff_fffd_fddf_d000;

/// Locate the loaded ARM64 Linux kernel Image in `GuestMemory` and install an in-RAM
/// Gunyah SMC-to-MMIO trampoline on `__arm_smccc_smc` for Qualcomm SiP (`owner=0x02`)
/// and Trusted OS (`owner=0x32`) calls.
///
/// Leaves 100% of UFS disk partitions, AVB 2.0, dm-verity, SELinux Enforcing, and
/// `/proc/device-tree` untouched stock while letting stock `qcom-scm.ko`, `qtee_shmbridge`,
/// `smcinvoke_dlkm.ko`, `qcom_ice.ko`, `msm_kgsl.ko`, and `msm_drm.ko` run natively
/// under Qualcomm Type-1 Gunyah EL2 (which does not forward guest `SMC` traps to userspace).
fn install_gunyah_smc_bridge(mem: &GuestMemory) -> Result<bool, String> {
    if std::env::var("SILICAVM_DISABLE_SMC_BRIDGE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        return Ok(false);
    }

    // 1. Locate loaded ARM64 kernel Image in GuestMemory via `ARM\x64` header magic at +0x38.
    //    Scan standard Gunyah / KVM load addresses (0x8000_0000, 0x8008_0000, and every
    //    2 MiB boundary up to 0x8200_0000, covering `--protected-vm-pseudo-unprotected` at 0x8060_0000).
    let mut candidates = vec![0x8000_0000u64, 0x8008_0000];
    for step in 1..=16u64 {
        candidates.push(0x8000_0000 + step * 0x0020_0000);
    }
    let mut kernel_base = None;
    let mut hdr = [0u8; 64];
    for base in candidates {
        if mem.read_exact_at_addr(&mut hdr, GuestAddress(base)).is_ok()
            && &hdr[0x38..0x3c] == b"ARMd"
        {
            kernel_base = Some(base);
            break;
        }
    }
    let Some(kbase) = kernel_base else {
        base::warn!("SilicaVM: ARM64 kernel Image not found in guest RAM; skipping Gunyah SMC bridge");
        return Ok(false);
    };

    // 2. Scan first 1 MiB of kernel `.text` for canonical GKI `arch/arm64/kernel/smccc-call.S`
    //    `__arm_smccc_smc` sequence:
    //      stp x29, x30, [sp, #-16]! ; mov x29, sp ; nop ; smc #0 ; ldr x4, [sp, #16] ; stp x0, x1, [x4] ; stp x2, x3, [x4, #16]
    const SCAN_LEN: usize = 0x0010_0000;
    let mut text = vec![0u8; SCAN_LEN];
    mem.read_exact_at_addr(&mut text, GuestAddress(kbase))
        .map_err(|e| format!("failed to read kernel .text at {kbase:#x}: {e}"))?;

    const SMCCC_SIG: [u32; 7] = [
        0xa9bf_7bfd,
        0x9100_03fd,
        0xd503_201f,
        0xd400_0003, // smc #0 at index 3 (+12 bytes)
        0xf940_0be4,
        0xa900_0480,
        0xa901_0c82,
    ];
    let mut smc_insn_off: Option<usize> = None;
    for off in (0..SCAN_LEN.saturating_sub(SMCCC_SIG.len() * 4)).step_by(4) {
        let mut matched = true;
        for (i, &want) in SMCCC_SIG.iter().enumerate() {
            let word = u32::from_le_bytes(text[off + i * 4..off + (i + 1) * 4].try_into().unwrap());
            if word != want {
                matched = false;
                break;
            }
        }
        if matched {
            smc_insn_off = Some(off + 12);
            break;
        }
    }
    let Some(smc_off) = smc_insn_off else {
        base::warn!("SilicaVM: __arm_smccc_smc signature not found in kernel .text; skipping Gunyah SMC bridge");
        return Ok(false);
    };

    // 3. Find a 128-byte aligned run of >= 256 zero bytes in `.text` after `smc_off`
    //    (page-alignment padding inside permanent RX `.text`, within +/- 128 MiB).
    let mut tramp_off: Option<usize> = None;
    let mut pos = (smc_off + 0x1000) & !0x7f;
    while pos + 256 <= SCAN_LEN {
        if text[pos..pos + 256].iter().all(|&b| b == 0) {
            tramp_off = Some(pos);
            break;
        }
        pos += 128;
    }
    let Some(tramp) = tramp_off else {
        base::warn!("SilicaVM: no executable zero-padding slot found in kernel .text; skipping Gunyah SMC bridge");
        return Ok(false);
    };

    // 4. Determine FIX_EARLYCON_MEM_BASE VA (allow explicit override via env if ever needed).
    let fix_earlycon_va = std::env::var("SILICAVM_FIX_EARLYCON_VA")
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .unwrap_or(DEFAULT_FIX_EARLYCON_MEM_BASE);
    let mailbox_va = fix_earlycon_va + GENI_SMC_MAILBOX_OFFSET;
    let lo16 = (mailbox_va & 0xffff) as u32;
    let mid16 = ((mailbox_va >> 16) & 0xffff) as u32;
    let hi16 = ((mailbox_va >> 32) & 0xffff) as u32;
    let top16 = ((mailbox_va >> 48) & 0xffff) as u32;

    let encode_b = |from_off: usize, to_off: usize| -> u32 {
        let delta = (to_off as isize) - (from_off as isize);
        let imm26 = ((delta >> 2) as u32) & 0x03ff_ffff;
        0x1400_0000 | imm26
    };

    let ret_off = smc_off + 4;
    // 31-instruction IRQ-safe, lock-free per-vCPU ARM64 trampoline (124 bytes):
    //   - Intercepts Qualcomm SiP (owner=0x02) and Trusted OS / SMCINVOKE (owner=0x32)
    //   - Passes PSCI / SMCCC_VERSION / Gunyah hypercalls straight through `smc #0`
    //   - Disables IRQs across the 12 MMIO accesses (`daif`) to prevent migration/reentrancy
    //   - Uses single-register 64-bit `str`/`ldr` (ISV=1) for Gunyah MMIO trap compatibility
    let trampoline: [u32; 31] = [
        0xd358_7409,                       //  0: ubfx x9, x0, #24, #6
        0xf100_093f,                       //  1: cmp  x9, #0x02  (ARM_SMCCC_OWNER_SIP)
        0x5400_0060,                       //  2: b.eq +3 (-> 5)
        0xf100_c93f,                       //  3: cmp  x9, #0x32  (ARM_SMCCC_OWNER_TRUSTED_OS)
        0x5400_0321,                       //  4: b.ne +25 (-> 29: real smc #0)
        0xd53b_422b,                       //  5: mrs  x11, daif
        0xd503_42df,                       //  6: msr  daifset, #2
        0xd280_0009 | (lo16 << 5),         //  7: movz x9, #lo16
        0xf2a0_0009 | (mid16 << 5),        //  8: movk x9, #mid16, lsl #16
        0xf2c0_0009 | (hi16 << 5),         //  9: movk x9, #hi16,  lsl #32
        0xf2e0_0009 | (top16 << 5),        // 10: movk x9, #top16, lsl #48
        0xd538_00aa,                       // 11: mrs  x10, mpidr_el1
        0xca4a_214a,                       // 12: eor  x10, x10, x10, lsr #8
        0x9240_0d4a,                       // 13: and  x10, x10, #0xf
        0x8b0a_1929,                       // 14: add  x9, x9, x10, lsl #6
        0xf900_0120,                       // 15: str  x0, [x9, #0x00]
        0xf900_0521,                       // 16: str  x1, [x9, #0x08]
        0xf900_0922,                       // 17: str  x2, [x9, #0x10]
        0xf900_0d23,                       // 18: str  x3, [x9, #0x18]
        0xf900_1124,                       // 19: str  x4, [x9, #0x20]
        0xf900_1525,                       // 20: str  x5, [x9, #0x28]
        0xf900_1926,                       // 21: str  x6, [x9, #0x30]
        0xf900_1d27,                       // 22: str  x7, [x9, #0x38] (doorbell)
        0xf940_0120,                       // 23: ldr  x0, [x9, #0x00]
        0xf940_0521,                       // 24: ldr  x1, [x9, #0x08]
        0xf940_0922,                       // 25: ldr  x2, [x9, #0x10]
        0xf940_0d23,                       // 26: ldr  x3, [x9, #0x18]
        0xd51b_422b,                       // 27: msr  daif, x11
        encode_b(tramp + 28 * 4, ret_off), // 28: b ret_off
        0xd400_0003,                       // 29: smc #0
        encode_b(tramp + 30 * 4, ret_off), // 30: b ret_off
    ];

    let mut tramp_bytes = Vec::with_capacity(trampoline.len() * 4);
    for w in trampoline {
        tramp_bytes.extend_from_slice(&w.to_le_bytes());
    }
    mem.write_all_at_addr(&tramp_bytes, GuestAddress(kbase + tramp as u64))
        .map_err(|e| format!("failed to write SMC trampoline at {:#x}: {e}", kbase + tramp as u64))?;

    let branch_insn = encode_b(smc_off, tramp).to_le_bytes();
    mem.write_all_at_addr(&branch_insn, GuestAddress(kbase + smc_off as u64))
        .map_err(|e| format!("failed to patch __arm_smccc_smc at {:#x}: {e}", kbase + smc_off as u64))?;

    base::info!(
        "SilicaVM: installed Gunyah SMC-to-MMIO bridge (kernel={:#x}, smc={:#x} -> tramp={:#x}, mailbox_va={:#x}, UFS stock ROM untouched)",
        kbase,
        kbase + smc_off as u64,
        kbase + tramp as u64,
        mailbox_va
    );
    Ok(true)
}

fn width_from_len(len: usize) -> AccessWidth {
    match len {
        1 => AccessWidth::U8,
        2 => AccessWidth::U16,
        8 => AccessWidth::U64,
        _ => AccessWidth::U32,
    }
}

fn read_le_value(data: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = data.len().min(8);
    buf[..n].copy_from_slice(&data[..n]);
    u64::from_le_bytes(buf)
}

fn write_le_value(val: u64, data: &mut [u8]) {
    let bytes = val.to_le_bytes();
    let n = data.len().min(8);
    data[..n].copy_from_slice(&bytes[..n]);
}

/// Generic adapter bridging any `core_bus::MmioDevice` into `crosvm`'s `BusDevice`.
struct MmioDeviceAdapter<D: MmioDevice> {
    inner: D,
}

impl<D: MmioDevice> MmioDeviceAdapter<D> {
    fn new(inner: D) -> Self {
        Self { inner }
    }
}

impl<D: MmioDevice> BusDevice for MmioDeviceAdapter<D> {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::MbiFrame.into()
    }

    fn debug_label(&self) -> String {
        self.inner.debug_label().to_owned()
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let val = self.inner.read(info.offset, width_from_len(data.len()));
        write_le_value(val, data);
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        let val = read_le_value(data);
        self.inner
            .write(info.offset, width_from_len(data.len()), val);
    }
}

impl<D: MmioDevice> Suspendable for MmioDeviceAdapter<D> {
    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(())
    }

    fn restore(&mut self, _data: AnySnapshot) -> anyhow::Result<()> {
        Ok(())
    }

    fn sleep(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    fn wake(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Specialized Qualcomm GENI Debug UART adapter that flushes guest earlycon/dmesg
/// bytes live to `SILICAVM_UART_LOG` (if configured) and `crosvm` logs.
struct GeniUartAdapter {
    inner: Sm8750GeniUart,
    mem: GuestMemory,
    log_file: Option<File>,
    line_buf: Vec<u8>,
    irq_evt: Option<IrqEdgeEvent>,
    smc_log_budget: u32,
    ipcc_handle: Arc<std::sync::Mutex<Option<Arc<Mutex<IpccGlinkAdapter>>>>>,
}

impl GeniUartAdapter {
    fn new(
        base: u64,
        mem: GuestMemory,
        irq_evt: Option<IrqEdgeEvent>,
        ipcc_handle: Arc<std::sync::Mutex<Option<Arc<Mutex<IpccGlinkAdapter>>>>>,
    ) -> Self {
        let log_file = std::env::var("SILICAVM_UART_LOG").ok().and_then(|path| {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|e| base::warn!("silicavm: failed to open GENI UART log {path}: {e}"))
                .ok()
        });
        Self {
            inner: Sm8750GeniUart::new(base),
            mem,
            log_file,
            line_buf: Vec::with_capacity(256),
            irq_evt,
            smc_log_budget: 512,
            ipcc_handle,
        }
    }

    fn drain_tx(&mut self) {
        let smc_entries = self.inner.take_smc_log();
        for (args, res) in smc_entries {
            let is_pas = ((args[0] >> 8) & 0xff) == 0x02;
            if is_pas || self.smc_log_budget > 0 {
                if !is_pas {
                    self.smc_log_budget -= 1;
                }
                base::info!(
                    "[silicavm-smc] fid={:#010x} a1={:#x} a2={:#x} a3={:#x} -> x0={:#x} x1={:#x} x2={:#x}",
                    args[0], args[1], args[2], args[3], res.x0, res.x1, res.x2
                );
            }
            // When `qcom_q6v5_pas` calls `qcom_scm_pas_auth_and_reset(pas_id=1)` for ADSP,
            // fire IPCC `handover` (3, 4) and `ready` (3, 5) so `qcom_q6v5_wait_for_start`
            // completes and `qcom_glink_smem` brings up the `IPCRTR` QRTR Sensor Hub channel.
            if is_pas && (args[0] & 0xff) == 0x05 && args[2] == 1 {
                if let Ok(guard) = self.ipcc_handle.lock() {
                    if let Some(ref ipcc) = *guard {
                        ipcc.lock().trigger_adsp_ready();
                    }
                }
            }
        }
        if self.smc_log_budget > 0 {
            for tr in self.inner.take_mink_traces() {
                let hex_in: String = tr
                    .in0_preview
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join("");
                base::info!(
                    "[silicavm-mink] cxt={:#x} ({}) op={:#x} counts={:#x} (bi={},bo={},oi={},oo={}) in0=[{}] -> handles={:?} rc={}",
                    tr.cxt,
                    tr.kind_desc,
                    tr.op,
                    tr.counts,
                    tr.bi,
                    tr.bo,
                    tr.oi,
                    tr.oo,
                    hex_in,
                    tr.allocated_handles,
                    tr.result
                );
            }
        }
        let chunk = self.inner.take_output();
        if chunk.is_empty() {
            return;
        }
        if let Some(ref mut f) = self.log_file {
            let _ = f.write_all(&chunk);
            let _ = f.flush();
        }
        for &b in &chunk {
            if b == b'\n' || self.line_buf.len() >= 256 {
                let line = String::from_utf8_lossy(&self.line_buf);
                base::info!("[guest-geni-uart] {}", line.trim_end_matches('\r'));
                self.line_buf.clear();
            } else {
                self.line_buf.push(b);
            }
        }
        if let Some(ref evt) = self.irq_evt {
            let _ = evt.trigger();
        }
    }
}

impl BusDevice for GeniUartAdapter {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::MbiFrame.into()
    }

    fn debug_label(&self) -> String {
        self.inner.debug_label().to_owned()
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let val = self.inner.read(info.offset, width_from_len(data.len()));
        write_le_value(val, data);
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        let val = read_le_value(data);
        let mem = self.mem.clone();
        self.inner.write_with_mem(
            info.offset,
            width_from_len(data.len()),
            val,
            |addr, dst| {
                mem.read_exact_at_addr(dst, GuestAddress(addr))
                    .map_err(|e| format!("MINK DMA read @ {addr:#x}: {e}"))
            },
            |addr, src| {
                mem.write_all_at_addr(src, GuestAddress(addr))
                    .map_err(|e| format!("MINK DMA write @ {addr:#x}: {e}"))
            },
        );
        self.drain_tx();
    }
}

impl Suspendable for GeniUartAdapter {
    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(())
    }

    fn restore(&mut self, _data: AnySnapshot) -> anyhow::Result<()> {
        Ok(())
    }

    fn sleep(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    fn wake(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// DMA + GICv3 IRQ adapter for `Sm8750UfsIceStub`.
/// Executes real UFSHCI UTRD -> UCD -> PRDT scatter-gather DMA directly over
/// `crosvm`'s `GuestMemory` and triggers a real Gunyah GICv3 SPI interrupt on completion.
struct UfsDeviceAdapter {
    inner: Sm8750UfsIceStub,
    mem: GuestMemory,
    irq_evt: Option<IrqEdgeEvent>,
    trace_budget: u32,
}

impl UfsDeviceAdapter {
    fn new(inner: Sm8750UfsIceStub, mem: GuestMemory, irq_evt: Option<IrqEdgeEvent>) -> Self {
        Self {
            inner,
            mem,
            irq_evt,
            trace_budget: 40,
        }
    }

    fn maybe_raise_irq(&self) {
        if self.inner.irq_pending() {
            if let Some(ref evt) = self.irq_evt {
                if let Err(e) = evt.trigger() {
                    base::warn!("silicavm-ufs: failed to trigger GICv3 SPI: {e}");
                }
            }
        }
    }
}

impl BusDevice for UfsDeviceAdapter {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::MbiFrame.into()
    }

    fn debug_label(&self) -> String {
        self.inner.debug_label().to_owned()
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let val = self.inner.read(info.offset, width_from_len(data.len()));
        write_le_value(val, data);
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        let val = read_le_value(data);
        self.inner
            .write(info.offset, width_from_len(data.len()), val);

        if info.offset == UFSHCI_REG_UTRLDBR && (val as u32) != 0 {
            if self.trace_budget > 0 {
                self.trace_budget -= 1;
                base::info!(
                    "silicavm-ufs: UTRLDBR={:#x} utrl_base={:#x}",
                    val as u32,
                    self.inner.utrl_base()
                );
            }
            let mem = self.mem.clone();
            let res = self.inner.process_doorbell(
                val as u32,
                |addr, dst| {
                    mem.read_exact_at_addr(dst, GuestAddress(addr))
                        .map_err(|e| format!("UFS DMA read @ {addr:#x} ({} B): {e}", dst.len()))
                },
                |addr, src| {
                    mem.write_all_at_addr(src, GuestAddress(addr))
                        .map_err(|e| format!("UFS DMA write @ {addr:#x} ({} B): {e}", src.len()))
                },
            );
            if let Err(e) = res {
                base::error!("silicavm-ufs: doorbell DMA error: {e}");
            }
            self.maybe_raise_irq();
        } else if info.offset == UFSHCI_REG_UICCMD || info.offset == UFSHCI_REG_UTMRLDBR {
            if self.trace_budget > 0 {
                self.trace_budget -= 1;
                base::info!(
                    "silicavm-ufs: off={:#x} val={:#x} irq_pending={}",
                    info.offset,
                    val as u32,
                    self.inner.irq_pending()
                );
            }
            self.maybe_raise_irq();
        } else if info.offset == UFSHCI_REG_IS {
            // Level-sensitive emulation over Gunyah edge-rising doorbell:
            // re-trigger if another completion bit arrived while ISR cleared IS.
            self.maybe_raise_irq();
        }
    }
}

impl Suspendable for UfsDeviceAdapter {
    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(())
    }

    fn restore(&mut self, _data: AnySnapshot) -> anyhow::Result<()> {
        Ok(())
    }

    fn sleep(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    fn wake(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Helper to read a little-endian `u64` from guest RAM for ARM64 LPAE page table walks.
fn read_guest_u64(mem: &GuestMemory, pa: u64) -> Option<u64> {
    let mut buf = [0u8; 8];
    mem.read_exact_at_addr(&mut buf, GuestAddress(pa)).ok()?;
    Some(u64::from_le_bytes(buf))
}

/// Fast 4-lane SIMD-friendly 256-bit page fingerprint (4 independent 64-bit lanes inside
/// the inner loop so LLVM auto-vectorizes to AArch64 NEON at full DRAM bandwidth).
#[inline]
fn hash_page_256_fast(data: &[u8]) -> [u64; 4] {
    let mut a0: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut a1: u64 = 0xbf58_476d_1ce4_e5b9;
    let mut a2: u64 = 0x94d0_49bb_1331_11eb;
    let mut a3: u64 = 0xd6e8_feb8_6659_fd93;
    for chunk in data.chunks_exact(32) {
        let w0 = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let w1 = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        let w2 = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
        let w3 = u64::from_le_bytes(chunk[24..32].try_into().unwrap());
        a0 = a0.rotate_left(13).wrapping_add(w0);
        a1 = a1.rotate_left(17).wrapping_add(w1);
        a2 = a2.rotate_left(23).wrapping_add(w2);
        a3 = a3.rotate_left(29).wrapping_add(w3);
    }
    [
        a0 ^ a2.rotate_left(31),
        a1 ^ a3.rotate_left(27),
        a2 ^ a0.rotate_left(19),
        a3 ^ a1.rotate_left(11),
    ]
}

/// Ensure the physical SM8750 OLED panel backlight is actively lit after `DRM_IOCTL_MODE_SETCRTC`
/// (Samsung SDE resets `actual_brightness=0` across `dsi_panel_disable`/`enable` and only sends
/// `ss_brightness_dcs` when a changed value is written to `panel0-backlight/brightness`).
fn ensure_host_backlight_on() {
    const BL_PATH: &str = "/sys/class/backlight/panel0-backlight/brightness";
    const SAVED_PATH: &str = "/data/local/tmp/silicavm/host_brightness.saved";
    let saved = std::fs::read_to_string(SAVED_PATH)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let cur = std::fs::read_to_string(BL_PATH)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let target = saved.max(cur).clamp(1800, 6000);
    // Write `target - 1` then `target` so the Linux backlight driver always invokes update_status.
    let _ = std::fs::write(BL_PATH, format!("{}\n", target.saturating_sub(1)));
    let _ = std::fs::write(BL_PATH, format!("{target}\n"));
}

/// Apply a guest DCS `0x51` brightness level (`0..=4095`) directly onto the physical host
/// `/sys/class/backlight/panel0-backlight/brightness` node (`0` blanks the OLED when guest sleeps;
/// `1..=4095` uses a perceptual gamma curve `8..=5508` so minimum brightness is genuinely dim
/// ~2-5 nits while maximum reaches ~1080 nits HBM).
fn apply_host_backlight_level(
    guest_level: u32,
    last_level: &mut Option<u32>,
    last_nonzero: &mut u32,
) {
    const BL_PATH: &str = "/sys/class/backlight/panel0-backlight/brightness";
    let clamped = guest_level.min(4095);
    if *last_level == Some(clamped) {
        return;
    }
    let was_off = *last_level == Some(0);
    *last_level = Some(clamped);
    if clamped == 0 {
        let _ = std::fs::write(BL_PATH, "0\n");
        return;
    }
    *last_nonzero = clamped;
    let t = (f64::from(clamped) / 4095.0).clamp(0.0, 1.0);
    let host_target = (8.0 + t.powf(1.85) * 5500.0).round() as u32;
    if was_off {
        let _ = wake_host_touchscreen();
        // Samsung SDE needs a changed value to emit `ss_brightness_dcs` after blanking.
        let _ = std::fs::write(BL_PATH, format!("{}\n", host_target.saturating_sub(1).max(1)));
    }
    let _ = std::fs::write(BL_PATH, format!("{host_target}\n"));
}

type DisplayMailbox = Arc<(
    std::sync::Mutex<Option<(qcom_sm8750::CommittedFrame, qcom_sm8750::SmmuContextState)>>,
    Condvar,
)>;

/// Live MDSS DPU v12.0 display scanout adapter: captures `CTL_START`/`CTL_FLUSH` atomic
/// commits in < 5 us on the vCPU MMIO thread and hands `(CommittedFrame, SmmuContextState)`
/// to a dedicated async `silicavm-display` presenter thread using batched L3 page-table walks,
/// double-buffered hardware UBWC v5.0 framebuffers, and VSYNC `DRM_IOCTL_MODE_PAGE_FLIP`.
struct MdssDisplayAdapter {
    inner: Sm8750MdssSde,
    mem: GuestMemory,
    smmu: Arc<std::sync::Mutex<SmmuSharedState>>,
    irq_evt: Option<Arc<IrqEdgeEvent>>,
    irq_banks: Arc<std::sync::Mutex<qcom_sm8750::MdssIrqBankState>>,
    last_seq: u64,
    last_cb_idx: Option<usize>,
    trace_budget: u32,
    dsi_cmd_log_budget: u32,
    last_guest_bl: Option<u32>,
    last_nonzero_bl: u32,
    mailbox: Option<DisplayMailbox>,
}

impl MdssDisplayAdapter {
    fn new(
        inner: Sm8750MdssSde,
        mem: GuestMemory,
        smmu: Arc<std::sync::Mutex<SmmuSharedState>>,
        irq_evt: Option<IrqEdgeEvent>,
    ) -> Self {
        let irq_evt = irq_evt.map(Arc::new);
        let irq_banks = inner.irq_state_handle();

        // Hardware 120 Hz VSYNC/TE ticker (`8333 us` period): delivers `INTF_TEAR_RD_PTR` /
        // `INTF_VSYNC` / `PP_RD_PTR` IRQs whenever guest `msm_drm` has VSYNC enabled, and drops
        // to low-power 50 ms polling when VSYNC is disabled so idle host CPU stays cool.
        if let Some(ref evt) = irq_evt {
            let vsync_banks = Arc::clone(&irq_banks);
            let vsync_evt = Arc::clone(evt);
            let _ = std::thread::Builder::new()
                .name("silicavm-vsync".to_string())
                .spawn(move || {
                    const PERIOD: std::time::Duration = std::time::Duration::from_micros(8333);
                    const IDLE_POLL: std::time::Duration = std::time::Duration::from_millis(50);
                    let mut next_tick = Instant::now() + PERIOD;
                    loop {
                        let vsync_armed = vsync_banks
                            .lock()
                            .ok()
                            .map(|st| st.has_enabled_vsync())
                            .unwrap_or(false);
                        if !vsync_armed {
                            std::thread::sleep(IDLE_POLL);
                            next_tick = Instant::now() + PERIOD;
                            continue;
                        }
                        let now = Instant::now();
                        if next_tick > now {
                            std::thread::sleep(next_tick - now);
                        }
                        next_tick += PERIOD;
                        let now2 = Instant::now();
                        if next_tick + PERIOD < now2 {
                            next_tick = now2 + PERIOD;
                        }
                        let should_pulse = vsync_banks
                            .lock()
                            .ok()
                            .map(|mut st| st.raise_vsync())
                            .unwrap_or(false);
                        if should_pulse {
                            let _ = vsync_evt.trigger();
                        }
                    }
                });
        }

        let present_enabled = std::env::var("SILICAVM_DISPLAY_PRESENT")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let mailbox = if present_enabled {
            match HostDrmDisplay::open() {
                Ok(drm) => {
                    if let Some(panel) = drm.primary_panel().cloned() {
                        let w = u32::from(panel.preferred_mode.hdisplay).max(1080);
                        let h = u32::from(panel.preferred_mode.vdisplay).max(2340);
                        match drm.create_dumb_fb(w, h) {
                            Ok(fb) => {
                                base::info!(
                                    "SilicaVM: attached live host /dev/dri/card0 scanout (conn={}, crtc={}, {}x{}@{}Hz, fb_id={})",
                                    panel.connector_id,
                                    panel.crtc_id,
                                    w,
                                    h,
                                    panel.preferred_mode.vrefresh,
                                    fb.fb_id
                                );
                                let mb: DisplayMailbox =
                                    Arc::new((std::sync::Mutex::new(None), Condvar::new()));
                                let mb_worker = Arc::clone(&mb);
                                let mem_worker = mem.clone();
                                let banks_worker = Arc::clone(&irq_banks);
                                let evt_worker = irq_evt.clone();
                                let _ = std::thread::Builder::new()
                                    .name("silicavm-display".to_string())
                                    .spawn(move || {
                                        Self::presenter_loop(
                                            mb_worker,
                                            mem_worker,
                                            drm,
                                            panel,
                                            fb,
                                            banks_worker,
                                            evt_worker,
                                        );
                                    });
                                Some(mb)
                            }
                            Err(e) => {
                                base::warn!("SilicaVM: host DRM dumb FB creation failed: {e}");
                                None
                            }
                        }
                    } else {
                        base::warn!("SilicaVM: host /dev/dri/card0 has no connected panel");
                        None
                    }
                }
                Err(e) => {
                    base::warn!("SilicaVM: could not open host /dev/dri/card0: {e}");
                    None
                }
            }
        } else {
            None
        };
        Self {
            inner,
            mem,
            smmu,
            irq_evt,
            irq_banks,
            last_seq: 0,
            last_cb_idx: None,
            trace_budget: 16,
            dsi_cmd_log_budget: 24,
            last_guest_bl: None,
            last_nonzero_bl: 2048,
            mailbox,
        }
    }

    fn handle_dsi_dma_cmd(&mut self, dma_addr: u32, dma_len: u32) {
        let len = (dma_len as usize).clamp(4, 64);
        let pa = {
            let iova = u64::from(dma_addr);
            let smmu_pa = self.smmu.lock().ok().and_then(|st| {
                st.translate_iova(self.last_cb_idx, iova, |p| read_guest_u64(&self.mem, p))
                    .map(|(_, p)| p)
            });
            smmu_pa.or_else(|| (iova >= 0x8000_0000).then_some(iova))
        };
        let Some(pa) = pa else {
            return;
        };
        let mut buf = [0u8; 64];
        if self
            .mem
            .read_exact_at_addr(&mut buf[..len], GuestAddress(pa))
            .is_err()
        {
            return;
        }
        let dt = buf[2] & 0x3f;
        let mut parsed_bl: Option<u32> = None;
        let mut dcs_op: Option<u8> = None;
        match dt {
            0x05 => {
                // MIPI_DSI_DCS_SHORT_WRITE (0 params): 0x28 = Display Off, 0x29 = Display On
                dcs_op = Some(buf[0]);
                match buf[0] {
                    0x28 | 0x10 => parsed_bl = Some(0),
                    0x29 | 0x11 => {
                        if self.last_guest_bl == Some(0) {
                            parsed_bl = Some(self.last_nonzero_bl);
                        }
                    }
                    _ => {}
                }
            }
            0x15 => {
                // MIPI_DSI_DCS_SHORT_WRITE_PARAM (1 param): [cmd, val, 0x15, flags]
                dcs_op = Some(buf[0]);
                if buf[0] == 0x51 {
                    parsed_bl = Some((u32::from(buf[1]) * 4095) / 255);
                }
            }
            0x39 => {
                // MIPI_DSI_DCS_LONG_WRITE: [len_lo, len_hi, 0x39, flags, payload...]
                let plen = u16::from_le_bytes([buf[0], buf[1]]) as usize;
                if plen >= 2 && 4 + plen <= len {
                    dcs_op = Some(buf[4]);
                    if buf[4] == 0x51 {
                        if plen >= 3 {
                            let v = ((u32::from(buf[5]) << 8) | u32::from(buf[6])).min(4095);
                            parsed_bl = Some(v);
                        } else {
                            parsed_bl = Some((u32::from(buf[5]) * 4095) / 255);
                        }
                    }
                }
            }
            _ => {}
        }

        if let Some(bl) = parsed_bl {
            if self.dsi_cmd_log_budget > 0 {
                self.dsi_cmd_log_budget -= 1;
                base::info!(
                    "[silicavm-backlight] DSI DMA dt={:#04x} dcs={:?} guest_bl={}/4095 (dma={:#x} pa={:#x} len={})",
                    dt,
                    dcs_op,
                    bl,
                    dma_addr,
                    pa,
                    len
                );
            }
            apply_host_backlight_level(bl, &mut self.last_guest_bl, &mut self.last_nonzero_bl);
        } else if self.dsi_cmd_log_budget > 0 && len <= 16 {
            self.dsi_cmd_log_budget -= 1;
            base::info!(
                "[silicavm-dsi-cmd] dma={:#x} pa={:#x} len={} dt={:#04x} bytes={:02x?}",
                dma_addr,
                pa,
                len,
                dt,
                &buf[..len.min(12)]
            );
        }
    }

    fn presenter_loop(
        mailbox: DisplayMailbox,
        mem: GuestMemory,
        drm: HostDrmDisplay,
        panel: DisplayConnectorSummary,
        mut linear_fb: DumbFramebuffer,
        irq_banks: Arc<std::sync::Mutex<qcom_sm8750::MdssIrqBankState>>,
        irq_evt: Option<Arc<IrqEdgeEvent>>,
    ) {
        let mut host_ubwc_fbs: Vec<DumbFramebuffer> = Vec::new();
        let mut ubwc_spec: Option<(u16, u16, u32, usize)> = None;
        let mut ubwc_back_idx: usize = 0;
        let mut ubwc_disabled = false;
        let mut active_mode_ubwc: Option<bool> = None;
        let mut page_flip_ok = true;
        let mut presented_count: u64 = 0;
        let mut trace_budget: u32 = 16;
        let mut spans: Vec<(usize, u64, usize)> = Vec::with_capacity(512);

        loop {
            let (frame, ctx) = {
                let (lock, cvar) = &*mailbox;
                let mut guard = match lock.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                while guard.is_none() {
                    guard = match cvar.wait(guard) {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                }
                guard.take().unwrap()
            };

            let t0 = Instant::now();
            let mut presented_ubwc = false;

            if !ubwc_disabled
                && frame.ubwc_enabled
                && frame.meta_iova != 0
                && frame.iova > frame.meta_iova
            {
                let meta_size = (frame.iova - frame.meta_iova) as usize;
                let spec = (frame.width, frame.height, frame.stride, meta_size);
                if ubwc_spec != Some(spec) {
                    for old in host_ubwc_fbs.drain(..) {
                        drm.destroy_fb(old);
                    }
                    active_mode_ubwc = None;
                    // Allocate triple-buffered hardware UBWC v5.0 host FBs so rapid 120 Hz async
                    // page flips never overwrite a front buffer still being scanned out by SDE.
                    match drm.create_ubwc_fb(
                        u32::from(frame.width),
                        u32::from(frame.height),
                        frame.stride,
                        meta_size,
                    ) {
                        Ok(ufb0) => {
                            let w0 = ufb0.width;
                            let h0 = ufb0.height;
                            let p0 = ufb0.pitch;
                            let sz0 = ufb0.size;
                            host_ubwc_fbs.push(ufb0);
                            for _ in 0..2 {
                                if let Ok(extra) = drm.create_ubwc_fb(
                                    u32::from(frame.width),
                                    u32::from(frame.height),
                                    frame.stride,
                                    meta_size,
                                ) {
                                    host_ubwc_fbs.push(extra);
                                }
                            }
                            let ids: Vec<u32> = host_ubwc_fbs.iter().map(|b| b.fb_id).collect();
                            base::info!(
                                "[silicavm-mdss] allocated hardware UBWC v5.0 host FB ring (fbs={:?}, {}x{} pitch={} meta={} total={})",
                                ids,
                                w0,
                                h0,
                                p0,
                                meta_size,
                                sz0
                            );
                            ubwc_spec = Some(spec);
                            ubwc_back_idx = 0;
                        }
                        Err(e) => {
                            base::warn!(
                                "[silicavm-mdss] create_ubwc_fb unavailable ({e}); falling back to linear XRGB8888"
                            );
                            ubwc_disabled = true;
                        }
                    }
                }

                let fb_count = host_ubwc_fbs.len();
                let has_multi_buf = fb_count >= 2;
                let target_idx = if fb_count > 0 { ubwc_back_idx % fb_count } else { 0 };
                let mut ubwc_failed = false;
                if let Some(ufb) = host_ubwc_fbs.get_mut(target_idx) {
                    let dst = ufb.pixels_mut();
                    let total = dst.len();
                    SmmuSharedState::translate_range_spans_zero_copy_into(
                        ctx.ttbr0,
                        ctx.tcr,
                        u64::from(frame.meta_iova),
                        total,
                        &|pa, f| {
                            if let Ok(vslice) = mem.get_slice_at_addr(GuestAddress(pa), 4096) {
                                // SAFETY: `vslice` is a valid 4096-byte slice into crosvm's live guest RAM mmap.
                                let page = unsafe { &*(vslice.as_ptr() as *const [u8; 4096]) };
                                f(page);
                            }
                        },
                        &mut spans,
                    );
                    for &(dst_off, pa, len) in &spans {
                        if let Ok(vslice) = mem.get_slice_at_addr(GuestAddress(pa), len) {
                            // SAFETY: `vslice` is valid for `len` bytes of live guest RAM.
                            let src = unsafe { std::slice::from_raw_parts(vslice.as_ptr(), len) };
                            dst[dst_off..dst_off + len].copy_from_slice(src);
                        }
                    }
                    // Drain ARM64 write-combining stores into DRAM before handing the UBWC buffer
                    // to the host DPU so zero un-flushed 64B tiles appear as blue micro-glitches.
                    std::sync::atomic::fence(Ordering::SeqCst);
                    #[cfg(target_arch = "aarch64")]
                    unsafe {
                        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
                    }
                    let copy_us = t0.elapsed().as_micros();
                    let t_flip = Instant::now();

                    let flip_res = if active_mode_ubwc == Some(true) && page_flip_ok && has_multi_buf
                    {
                        match drm.page_flip(&panel, ufb) {
                            Ok(()) => Ok(()),
                            Err(e) => {
                                base::warn!(
                                    "[silicavm-mdss] DRM page_flip failed ({e}); falling back to SETCRTC"
                                );
                                page_flip_ok = false;
                                drm.present(&panel, ufb)
                            }
                        }
                    } else {
                        drm.present(&panel, ufb)
                    };

                    match flip_res {
                        Ok(()) => {
                            let was_inactive = active_mode_ubwc.is_none();
                            presented_ubwc = true;
                            active_mode_ubwc = Some(true);
                            presented_count += 1;
                            if was_inactive {
                                ensure_host_backlight_on();
                            }
                            if has_multi_buf {
                                ubwc_back_idx = (ubwc_back_idx + 1) % fb_count;
                            }
                            let flip_us = t_flip.elapsed().as_micros();
                            if trace_budget > 0 || presented_count % 120 == 0 {
                                if trace_budget > 0 {
                                    trace_budget -= 1;
                                }
                                base::info!(
                                    "[silicavm-mdss] host DRM UBWC-HW present OK (commit #{}, pipe={:#x}, fb={}, spans={}, copy={}us, flip={}us, page_flip={})",
                                    frame.seq,
                                    frame.pipe_base,
                                    ufb.fb_id,
                                    spans.len(),
                                    copy_us,
                                    flip_us,
                                    page_flip_ok,
                                );
                            }
                        }
                        Err(e) => {
                            base::warn!(
                                "[silicavm-mdss] host DRM UBWC-HW present failed ({e}); disabling UBWC path"
                            );
                            ubwc_failed = true;
                        }
                    }
                }
                if ubwc_failed {
                    ubwc_disabled = true;
                    for old in host_ubwc_fbs.drain(..) {
                        drm.destroy_fb(old);
                    }
                    active_mode_ubwc = None;
                }
            }

            if !presented_ubwc {
                let src_stride = (frame.stride as usize).max((frame.width as usize) * 4);
                let dst_stride = linear_fb.pitch as usize;
                let copy_w = ((frame.width as usize) * 4).min(src_stride).min(dst_stride);
                let copy_h = (frame.height as usize).min(linear_fb.height as usize);
                if copy_w > 0 && copy_h > 0 {
                    let total = copy_h * src_stride;
                    SmmuSharedState::translate_range_spans_zero_copy_into(
                        ctx.ttbr0,
                        ctx.tcr,
                        u64::from(frame.iova),
                        total,
                        &|pa, f| {
                            if let Ok(vslice) = mem.get_slice_at_addr(GuestAddress(pa), 4096) {
                                let page = unsafe { &*(vslice.as_ptr() as *const [u8; 4096]) };
                                f(page);
                            }
                        },
                        &mut spans,
                    );
                    let pixels = linear_fb.pixels_mut();
                    if src_stride == dst_stride {
                        for &(dst_off, pa, len) in &spans {
                            let end = (dst_off + len).min(pixels.len());
                            if end > dst_off {
                                let copy_len = end - dst_off;
                                if let Ok(vslice) = mem.get_slice_at_addr(GuestAddress(pa), copy_len) {
                                    let src = unsafe { std::slice::from_raw_parts(vslice.as_ptr(), copy_len) };
                                    pixels[dst_off..end].copy_from_slice(src);
                                }
                            }
                        }
                    } else {
                        for &(src_off, pa, len) in &spans {
                            let mut rem = len;
                            let mut cur_src = src_off;
                            let mut cur_pa = pa;
                            while rem > 0 {
                                let row = cur_src / src_stride;
                                let col = cur_src % src_stride;
                                if row >= copy_h {
                                    break;
                                }
                                let row_rem = src_stride - col;
                                let step = rem.min(row_rem);
                                if col < copy_w {
                                    let take = step.min(copy_w - col);
                                    let dst_off = row * dst_stride + col;
                                    let _ = mem.read_exact_at_addr(
                                        &mut pixels[dst_off..dst_off + take],
                                        GuestAddress(cur_pa),
                                    );
                                }
                                cur_src += step;
                                cur_pa += step as u64;
                                rem -= step;
                            }
                        }
                    }
                    if let Ok(()) = drm.present(&panel, &linear_fb) {
                        active_mode_ubwc = Some(false);
                        presented_count += 1;
                        if trace_budget > 0 {
                            trace_budget -= 1;
                            base::info!(
                                "[silicavm-mdss] host DRM LINEAR present OK (commit #{}, pipe={:#x}, spans={})",
                                frame.seq,
                                frame.pipe_base,
                                spans.len(),
                            );
                        }
                    }
                }
            }

            // Signal commit completion (`WR_PTR` / `PP_DONE` / `CTL_DONE`) immediately after
            // copying & flipping the frame so guest `msm_drm` wakes in ~1.2 ms instead of 100 ms.
            let should_pulse = irq_banks
                .lock()
                .ok()
                .map(|mut st| st.raise_commit_done())
                .unwrap_or(false);
            if should_pulse {
                if let Some(ref evt) = irq_evt {
                    let _ = evt.trigger();
                }
            }
        }
    }

    fn pulse_commit_done(&self) {
        let should_pulse = self
            .irq_banks
            .lock()
            .ok()
            .map(|mut st| st.raise_commit_done())
            .unwrap_or(false);
        if should_pulse {
            if let Some(ref evt) = self.irq_evt {
                let _ = evt.trigger();
            }
        }
    }

    fn scanout_committed_frame(&mut self) {
        let kickoff = self.inner.take_ctl_kickoff_pending();
        let frame = self.inner.latest_committed_frame();
        if frame.seq == 0 || frame.seq == self.last_seq {
            if kickoff {
                self.pulse_commit_done();
            }
            return;
        }
        self.last_seq = frame.seq;

        let iova_base = u64::from(frame.iova);
        let translated = self.smmu.lock().ok().and_then(|st| {
            let hit = st.translate_iova(self.last_cb_idx, iova_base, |pa| {
                read_guest_u64(&self.mem, pa)
            })?;
            Some((hit.0, hit.1, st.contexts[hit.0].clone()))
        });

        let mut enqueued = false;
        if let Some((cb_idx, first_pa, ctx)) = translated {
            self.last_cb_idx = Some(cb_idx);
            if self.trace_budget > 0 {
                self.trace_budget -= 1;
                let en_summary = self
                    .irq_banks
                    .lock()
                    .ok()
                    .map(|st| st.enabled_summary())
                    .unwrap_or_default();
                base::info!(
                    "[silicavm-mdss] commit #{} pipe={:#x} iova={:#x} meta={:#x} {}x{} stride={} fmt={:#x} ubwc={} pa={:#x} irq_en={:x?}",
                    frame.seq,
                    frame.pipe_base,
                    frame.iova,
                    frame.meta_iova,
                    frame.width,
                    frame.height,
                    frame.stride,
                    frame.format,
                    frame.ubwc_enabled,
                    first_pa,
                    en_summary
                );
            }
            if let Some(ref mb) = self.mailbox {
                let (lock, cvar) = &**mb;
                if let Ok(mut slot) = lock.lock() {
                    *slot = Some((frame, ctx));
                    cvar.notify_one();
                    enqueued = true;
                }
            }
        }

        if !enqueued {
            self.pulse_commit_done();
        }
    }
}

impl BusDevice for MdssDisplayAdapter {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::MbiFrame.into()
    }

    fn debug_label(&self) -> String {
        self.inner.debug_label().to_owned()
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let val = self.inner.read(info.offset, width_from_len(data.len()));
        write_le_value(val, data);
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        let val = read_le_value(data);
        self.inner
            .write(info.offset, width_from_len(data.len()), val);
        if let Some((dma_addr, dma_len)) = self.inner.take_dsi_dma_cmd() {
            self.handle_dsi_dma_cmd(dma_addr, dma_len);
        }
        if self.inner.take_irq_pending() {
            if let Some(ref evt) = self.irq_evt {
                let _ = evt.trigger();
            }
        }
        self.scanout_committed_frame();
    }
}

impl Suspendable for MdssDisplayAdapter {
    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(())
    }
    fn restore(&mut self, _data: AnySnapshot) -> anyhow::Result<()> {
        Ok(())
    }
    fn sleep(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn wake(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Adapter bridging Qualcomm SM8750 IPCC v1 (`0x0040_6000`) doorbells to the
/// SMEM GLINK (`IPCRTR`) + QRTR v1 + QMI Sensor Hub (`SNS_CLIENT_SVC` = 400) engine.
struct IpccGlinkAdapter {
    ipcc: Sm8750Ipcc,
    hub: GlinkQrtrSensorHub,
    mem: GuestMemory,
    apps_smmu: Arc<std::sync::Mutex<SmmuSharedState>>,
    irq_evt: IrqLevelEvent,
    host_sensors: Option<HostSensorBridge>,
    host_audio: Option<HostAudioBridge>,
    self_weak: Option<Weak<Mutex<IpccGlinkAdapter>>>,
    sensor_sample_log_counts: std::collections::HashMap<String, u8>,
    audio_log_budget: u32,
    last_logged_audio_cfg: Option<(u32, u32, u16, u16, u16, u16, bool, u32, bool)>,
    log_budget: u32,
}

impl IpccGlinkAdapter {
    fn new(
        ipcc: Sm8750Ipcc,
        mem: GuestMemory,
        apps_smmu: Arc<std::sync::Mutex<SmmuSharedState>>,
        irq_evt: IrqLevelEvent,
    ) -> Self {
        Self {
            ipcc,
            hub: GlinkQrtrSensorHub::new(),
            mem,
            apps_smmu,
            irq_evt,
            host_sensors: None,
            host_audio: None,
            self_weak: None,
            sensor_sample_log_counts: std::collections::HashMap::new(),
            audio_log_budget: 16,
            last_logged_audio_cfg: None,
            log_budget: 24,
        }
    }

    /// Translate an AudioReach DMA-BUF IOVA (`apps-smmu` SID `0x1000`) page-by-page into
    /// real guest physical RAM (handling both >4 GiB pages and scattered non-contiguous
    /// system-heap allocations with zero `swiotlb` bounce).
    fn read_audio_iova_buf(
        mem: &GuestMemory,
        apps_smmu: &Arc<std::sync::Mutex<SmmuSharedState>>,
        iova_base: u64,
        dst: &mut [u8],
    ) -> Option<u64> {
        const AUDIO_ION_SID: u16 = 0x1000;
        let mut first_pa = None;
        let mut off = 0usize;
        while off < dst.len() {
            let cur_iova = iova_base.wrapping_add(off as u64);
            let page_off = (cur_iova as usize) & 0xfff;
            let chunk = (4096 - page_off).min(dst.len() - off);
            let pa = apps_smmu
                .lock()
                .ok()
                .and_then(|st| {
                    st.translate_iova_for_sid(AUDIO_ION_SID, cur_iova, |p| read_guest_u64(mem, p))
                        .map(|(_, pa)| pa)
                })
                .unwrap_or(cur_iova);
            if first_pa.is_none() {
                first_pa = Some(pa);
            }
            let _ = mem.read_exact_at_addr(&mut dst[off..off + chunk], GuestAddress(pa));
            off += chunk;
        }
        first_pa
    }

    fn write_audio_iova_buf(
        mem: &GuestMemory,
        apps_smmu: &Arc<std::sync::Mutex<SmmuSharedState>>,
        iova_base: u64,
        src: &[u8],
    ) {
        const AUDIO_ION_SID: u16 = 0x1000;
        let mut off = 0usize;
        while off < src.len() {
            let cur_iova = iova_base.wrapping_add(off as u64);
            let page_off = (cur_iova as usize) & 0xfff;
            let chunk = (4096 - page_off).min(src.len() - off);
            let pa = apps_smmu
                .lock()
                .ok()
                .and_then(|st| {
                    st.translate_iova_for_sid(AUDIO_ION_SID, cur_iova, |p| read_guest_u64(mem, p))
                        .map(|(_, pa)| pa)
                })
                .unwrap_or(cur_iova);
            let _ = mem.write_all_at_addr(&src[off..off + chunk], GuestAddress(pa));
            off += chunk;
        }
    }

    fn set_host_sensors(&mut self, bridge: HostSensorBridge) {
        self.host_sensors = Some(bridge);
    }

    fn set_host_audio(&mut self, bridge: HostAudioBridge, self_weak: Weak<Mutex<IpccGlinkAdapter>>) {
        self.host_audio = Some(bridge);
        self.self_weak = Some(self_weak);
    }

    fn flush_async_rx(&mut self) -> bool {
        let mem = &self.mem;
        let wrote = self.hub.flush_rx_only(
            SM8750_ADSP_GLINK_DESC_PA,
            SM8750_ADSP_GLINK_RX_FIFO_PA,
            SMEM_ADSP_GLINK_FIFO_SIZE,
            &|pa, dst| mem.read_exact_at_addr(dst, GuestAddress(pa)).is_ok(),
            &|pa, src| mem.write_all_at_addr(src, GuestAddress(pa)).is_ok(),
        );
        if wrote {
            self.ipcc.queue_recv(IPCC_CLIENT_LPASS, IPCC_SIGNAL_GLINK);
            if self.ipcc.has_pending_irq() {
                let _ = self.irq_evt.trigger();
            }
        }
        wrote
    }

    /// Push an asynchronously completed GPR audio packet onto `adsp_apps` and ring IPCC.
    fn complete_gpr_packet(&mut self, rsp: Vec<u8>) {
        self.hub.push_gpr_response(rsp);
        let _ = self.flush_async_rx();
    }

    /// Inject a live physical sample from host `AF_QIPCRTR` SSC into active guest
    /// `sensors.qsh.so` subscriptions and ring the IPCC GLINK doorbell asynchronously.
    fn inject_host_sensor_sample(&mut self, data_type: &str, sample: HostSensorSample) {
        let queued = match &sample {
            HostSensorSample::Std { values, status } => {
                self.hub
                    .push_host_sensor_sample(data_type, values, *status, None, None)
            }
            HostSensorSample::Proximity { near, raw_adc } => {
                self.hub
                    .push_host_sensor_sample(data_type, &[], 3, Some((*near, *raw_adc)), None)
            }
            HostSensorSample::DeviceOrient { state } => {
                self.hub
                    .push_host_sensor_sample(data_type, &[], 3, None, Some(*state))
            }
        };
        if !queued {
            return;
        }
        if self.flush_async_rx() {
            let cnt = self
                .sensor_sample_log_counts
                .entry(data_type.to_string())
                .or_insert(0);
            if *cnt < 3 {
                *cnt += 1;
                base::info!(
                    "[silicavm-sensors] live sample -> guest '{}' ({:?})",
                    data_type,
                    sample
                );
            }
        }
    }

    /// Signal ADSP PAS `handover` `(3, 4)` and `ready` `(3, 5)` interrupts via IPCC
    /// after `qcom_scm_pas_auth_and_reset(pas_id=1)` succeeds.
    fn trigger_adsp_ready(&mut self) {
        self.ipcc.queue_recv(IPCC_CLIENT_LPASS, 4); // handover
        self.ipcc.queue_recv(IPCC_CLIENT_LPASS, 5); // ready
        if self.ipcc.has_pending_irq() {
            let _ = self.irq_evt.trigger();
        }
        base::info!(
            "[silicavm-adsp] PAS auth_and_reset(pas_id=1) -> queued IPCC handover(3,4) + ready(3,5) (pending={})",
            self.ipcc.has_pending_irq()
        );
    }
}

/// Convert Qualcomm AudioReach PCM (`S16_LE`, `S24_3LE`, `S24_LE` in 32-bit, `S32_LE`)
/// to host `S16_LE` with Q28 per-stream * device volume scaling (`0x1000_0000` = 0 dB),
/// silencing compressed offload frames.
fn normalize_audio_to_s16le(
    raw: &[u8],
    bits_per_sample: u16,
    q_factor: u16,
    alignment: u16,
    is_compressed: bool,
    gain_q28: u32,
    muted: bool,
) -> Vec<u8> {
    let apply_gain = |s: i16| -> i16 {
        if muted || gain_q28 == 0 {
            0
        } else if gain_q28 >= 0x1000_0000 {
            s
        } else {
            ((i64::from(s) * i64::from(gain_q28)) >> 28) as i16
        }
    };

    if is_compressed {
        let samples = (raw.len() / 2).max(1);
        return vec![0u8; samples * 2];
    }

    match bits_per_sample {
        32 => {
            let shift: u32 = if alignment == 2 || q_factor >= 28 {
                16
            } else if q_factor >= 25 {
                12
            } else if q_factor >= 20 {
                8
            } else {
                16
            };
            let mut out = Vec::with_capacity((raw.len() / 4) * 2);
            for c in raw.chunks_exact(4) {
                let s32 = i32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                let s16 = (s32 >> shift).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
                out.extend_from_slice(&apply_gain(s16).to_le_bytes());
            }
            out
        }
        24 => {
            let mut out = Vec::with_capacity((raw.len() / 3) * 2);
            for c in raw.chunks_exact(3) {
                let s16 = i16::from_le_bytes([c[1], c[2]]);
                out.extend_from_slice(&apply_gain(s16).to_le_bytes());
            }
            out
        }
        _ => {
            if !muted && gain_q28 >= 0x1000_0000 {
                return raw.to_vec();
            }
            let mut out = Vec::with_capacity(raw.len());
            for c in raw.chunks_exact(2) {
                let s16 = i16::from_le_bytes([c[0], c[1]]);
                out.extend_from_slice(&apply_gain(s16).to_le_bytes());
            }
            out
        }
    }
}

impl BusDevice for IpccGlinkAdapter {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::MbiFrame.into()
    }

    fn debug_label(&self) -> String {
        self.ipcc.debug_label().to_string()
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let width = width_from_len(data.len());
        let val = self.ipcc.read(info.offset, width);
        write_le_value(val, data);
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        let width = width_from_len(data.len());
        let val = read_le_value(data);
        self.ipcc.write(info.offset, width, val);
        if let Some((client, signal)) = self.ipcc.take_sent_doorbell() {
            let mut wrote = false;
            if client == IPCC_CLIENT_LPASS && signal == IPCC_SIGNAL_GLINK {
                let mem = &self.mem;
                let prev_qmi = self.hub.total_qmi_reqs;
                let prev_gpr = self.hub.total_gpr_reqs;
                wrote = self.hub.pump(
                    SM8750_ADSP_GLINK_DESC_PA,
                    SM8750_ADSP_GLINK_TX_FIFO_PA,
                    SM8750_ADSP_GLINK_RX_FIFO_PA,
                    SMEM_ADSP_GLINK_FIFO_SIZE,
                    &|pa, dst| mem.read_exact_at_addr(dst, GuestAddress(pa)).is_ok(),
                    &|pa, src| mem.write_all_at_addr(src, GuestAddress(pa)).is_ok(),
                );
                if wrote {
                    self.ipcc.queue_recv(IPCC_CLIENT_LPASS, IPCC_SIGNAL_GLINK);
                }
                if let Some(ref bridge) = self.host_sensors {
                    for cmd in self.hub.take_sensor_cmds() {
                        bridge.send_command(cmd);
                    }
                }
                for ev in self.hub.take_audio_events() {
                    match ev {
                        GprAudioEvent::SetCfgOutOfBand {
                            src_domain,
                            dst_domain,
                            src_port,
                            dst_port,
                            token,
                            opcode,
                            guest_pa,
                            payload_size,
                        } => {
                            const GPR_IBASIC_RSP_RESULT: u32 = 0x0200_1005;
                            const AR_EUNSUPPORTED: u32 = 5;
                            let len = (payload_size as usize).min(65536);
                            let mut cfg = vec![0u8; len];
                            let _ = Self::read_audio_iova_buf(
                                &self.mem,
                                &self.apps_smmu,
                                guest_pa,
                                &mut cfg,
                            );
                            let saw_compressed =
                                self.hub.apply_audio_set_cfg(src_port, dst_port, &cfg);
                            for t in self.hub.take_qmi_traces() {
                                base::info!("[silicavm-glink] (oob set_cfg): {t}");
                            }
                            let rsp_status = if saw_compressed { AR_EUNSUPPORTED } else { 0 };
                            let mut p = Vec::with_capacity(8);
                            p.extend_from_slice(&opcode.to_le_bytes());
                            p.extend_from_slice(&rsp_status.to_le_bytes());
                            let rsp = build_gpr_packet(
                                dst_domain,
                                src_domain,
                                dst_port,
                                src_port,
                                token,
                                GPR_IBASIC_RSP_RESULT,
                                &p,
                            );
                            self.hub.push_gpr_response(rsp);
                            let _ = self.flush_async_rx();
                        }
                        GprAudioEvent::WriteBuffer {
                            src_domain,
                            dst_domain,
                            src_port,
                            dst_port,
                            token,
                            data_addr_lsw,
                            data_addr_msw,
                            data_handle,
                            guest_pa,
                            data_size,
                            md_addr_lsw,
                            md_addr_msw,
                            md_handle,
                            sample_rate,
                            channels,
                            bits,
                            bits_per_sample,
                            q_factor,
                            alignment,
                            is_compressed,
                            gain_q28,
                            muted,
                        } => {
                            let len = (data_size as usize).min(65536);
                            let mut raw = vec![0u8; len];
                            let resolved_pa = Self::read_audio_iova_buf(
                                &self.mem,
                                &self.apps_smmu,
                                guest_pa,
                                &mut raw,
                            )
                            .unwrap_or(guest_pa);
                            // Normalize 24-bit packed (`S24_3LE`), 24-in-32 (`S24_LE`), and
                            // 32-bit (`S32_LE`) media streams cleanly to `S16_LE`, apply guest
                            // DSP per-session Q28 gain/mute, and silence any compressed offload
                            // buffers so music never bursts into full-scale static.
                            let pcm = normalize_audio_to_s16le(
                                &raw,
                                bits_per_sample,
                                q_factor,
                                alignment,
                                is_compressed,
                                gain_q28,
                                muted,
                            );
                            let cur_cfg = (
                                dst_port,
                                sample_rate,
                                channels,
                                bits,
                                bits_per_sample,
                                q_factor,
                                is_compressed,
                                gain_q28,
                                muted,
                            );
                            let cfg_changed = self.last_logged_audio_cfg != Some(cur_cfg);
                            if self.audio_log_budget > 0 || cfg_changed {
                                if self.audio_log_budget > 0 {
                                    self.audio_log_budget -= 1;
                                }
                                self.last_logged_audio_cfg = Some(cur_cfg);
                                let peak: i32 = pcm
                                    .chunks_exact(2)
                                    .map(|c| i32::from(i16::from_le_bytes([c[0], c[1]])).abs())
                                    .max()
                                    .unwrap_or(0);
                                base::info!(
                                    "[silicavm-audio] GPR WR_BUF dst={:#x} h={} iova={:#x} pa={:#x} len={}->{} peak={} {}Hz {}ch {}b/bps={} q={} al={} comp={} gain_q28={:#x} mute={} raw8={:02x?} tok={:#x}",
                                    dst_port,
                                    data_handle,
                                    guest_pa,
                                    resolved_pa,
                                    len,
                                    pcm.len(),
                                    peak,
                                    sample_rate,
                                    channels,
                                    bits,
                                    bits_per_sample,
                                    q_factor,
                                    alignment,
                                    is_compressed,
                                    gain_q28,
                                    muted,
                                    &raw[..raw.len().min(8)],
                                    token
                                );
                            }
                            let rsp = build_gpr_wr_done_v2(
                                dst_domain,
                                src_domain,
                                dst_port,
                                src_port,
                                token,
                                data_addr_lsw,
                                data_addr_msw,
                                data_handle,
                                md_addr_lsw,
                                md_addr_msw,
                                md_handle,
                            );
                            if let (Some(ref audio), Some(ref weak)) =
                                (&self.host_audio, &self.self_weak)
                            {
                                let weak_c = Weak::clone(weak);
                                audio.submit_playback(PlaybackSubmission {
                                    stream_id: dst_port,
                                    rate: sample_rate,
                                    channels,
                                    bits: 16,
                                    pcm,
                                    on_done: Box::new(move || {
                                        if let Some(arc) = weak_c.upgrade() {
                                            arc.lock().complete_gpr_packet(rsp);
                                        }
                                    }),
                                });
                            } else {
                                self.hub.push_gpr_response(rsp);
                                let _ = self.flush_async_rx();
                            }
                        }
                        GprAudioEvent::ReadBuffer {
                            src_domain,
                            dst_domain,
                            src_port,
                            dst_port,
                            token,
                            data_addr_lsw,
                            data_addr_msw,
                            data_handle,
                            guest_pa,
                            data_size,
                            md_addr_lsw,
                            md_addr_msw,
                            md_handle,
                            sample_rate,
                            channels,
                            bits,
                        } => {
                            let len = (data_size as usize).min(65536);
                            if self.audio_log_budget > 0 {
                                self.audio_log_budget -= 1;
                                base::info!(
                                    "[silicavm-audio] GPR RD_BUF pa={:#x} len={} {}Hz {}ch {}b tok={:#x}",
                                    guest_pa,
                                    len,
                                    sample_rate,
                                    channels,
                                    bits,
                                    token
                                );
                            }
                            if let (Some(ref audio), Some(ref weak)) =
                                (&self.host_audio, &self.self_weak)
                            {
                                let weak_c = Weak::clone(weak);
                                let mem_c = self.mem.clone();
                                let smmu_c = Arc::clone(&self.apps_smmu);
                                audio.submit_capture(CaptureRequest {
                                    rate: sample_rate,
                                    channels,
                                    bits,
                                    len,
                                    on_done: Box::new(move |pcm| {
                                        Self::write_audio_iova_buf(&mem_c, &smmu_c, guest_pa, &pcm);
                                        let rsp = build_gpr_rd_done_v2(
                                            dst_domain,
                                            src_domain,
                                            dst_port,
                                            src_port,
                                            token,
                                            data_addr_lsw,
                                            data_addr_msw,
                                            data_handle,
                                            pcm.len() as u32,
                                            md_addr_lsw,
                                            md_addr_msw,
                                            md_handle,
                                        );
                                        if let Some(arc) = weak_c.upgrade() {
                                            arc.lock().complete_gpr_packet(rsp);
                                        }
                                    }),
                                });
                            } else {
                                let rsp = build_gpr_rd_done_v2(
                                    dst_domain,
                                    src_domain,
                                    dst_port,
                                    src_port,
                                    token,
                                    data_addr_lsw,
                                    data_addr_msw,
                                    data_handle,
                                    len as u32,
                                    md_addr_lsw,
                                    md_addr_msw,
                                    md_handle,
                                );
                                self.hub.push_gpr_response(rsp);
                                let _ = self.flush_async_rx();
                            }
                        }
                    }
                }
                if self.hub.total_qmi_reqs > prev_qmi || self.hub.total_gpr_reqs > prev_gpr {
                    for trace in self.hub.take_qmi_traces() {
                        base::info!(
                            "[silicavm-glink] (qmi={} gpr={}): {}",
                            self.hub.total_qmi_reqs,
                            self.hub.total_gpr_reqs,
                            trace
                        );
                    }
                }
            }
            if self.log_budget > 0 {
                self.log_budget -= 1;
                let mut desc = [0u8; 16];
                let _ = self
                    .mem
                    .read_exact_at_addr(&mut desc, GuestAddress(SM8750_ADSP_GLINK_DESC_PA));
                let w0 = u32::from_le_bytes(desc[0..4].try_into().unwrap());
                let w1 = u32::from_le_bytes(desc[4..8].try_into().unwrap());
                let w2 = u32::from_le_bytes(desc[8..12].try_into().unwrap());
                let w3 = u32::from_le_bytes(desc[12..16].try_into().unwrap());
                base::info!(
                    "[silicavm-ipcc] guest doorbell client={} signal={} wrote={} pending={} qmi_reqs={} desc=[tx:{}/{} rx:{}/{}]",
                    client,
                    signal,
                    wrote,
                    self.ipcc.has_pending_irq(),
                    self.hub.total_qmi_reqs,
                    w0,
                    w1,
                    w2,
                    w3
                );
            }
        }
        // Re-assert level SPI whenever an enabled signal is pending (including right when
        // `qcom_glink_smem_register` calls `enable_irq()` -> `IPCC_REG_RECV_SIGNAL_ENABLE`).
        if self.ipcc.has_pending_irq() {
            let _ = self.irq_evt.trigger();
        }
    }
}

impl Suspendable for IpccGlinkAdapter {
    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(())
    }
    fn restore(&mut self, _data: AnySnapshot) -> anyhow::Result<()> {
        Ok(())
    }
    fn sleep(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn wake(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Live USB xHCI 1.10 Host Controller + Virtual CDC-ECM Ethernet Adapter (`generic-xhci`)
/// backed by `UserspaceNatGateway` (zero-virtio, HAL-free Internet for stock ROMs).
struct XhciNetAdapter {
    xhci: Sm8750XhciNet,
    mem: GuestMemory,
    irq_evt: IrqLevelEvent,
    last_irq: bool,
}

impl XhciNetAdapter {
    fn new(xhci: Sm8750XhciNet, mem: GuestMemory, irq_evt: IrqLevelEvent) -> Self {
        Self {
            xhci,
            mem,
            irq_evt,
            last_irq: false,
        }
    }

    fn sync_irq(&mut self, asserted: bool, force_retrigger: bool) {
        if asserted && (!self.last_irq || force_retrigger) {
            let _ = self.irq_evt.trigger();
        }
        self.last_irq = asserted;
    }

    fn poll_nat_async(&mut self) -> bool {
        let mem = &self.mem;
        let prev_tx = self.xhci.total_tx_frames;
        let asserted = self.xhci.pump(
            &|pa, dst| mem.read_exact_at_addr(dst, GuestAddress(pa)).is_ok(),
            &|pa, src| mem.write_all_at_addr(src, GuestAddress(pa)).is_ok(),
        );
        let moved = self.xhci.total_tx_frames > prev_tx;
        self.sync_irq(asserted, moved);
        moved
    }
}

impl BusDevice for XhciNetAdapter {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::MbiFrame.into()
    }

    fn debug_label(&self) -> String {
        self.xhci.debug_label().to_string()
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let width = width_from_len(data.len());
        let val = self.xhci.read(info.offset, width);
        write_le_value(val, data);
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        let width = width_from_len(data.len());
        let val = read_le_value(data);
        self.xhci.write(info.offset, width, val);
        if self.xhci.has_pending_work() {
            let mem = &self.mem;
            let asserted = self.xhci.pump(
                &|pa, dst| mem.read_exact_at_addr(dst, GuestAddress(pa)).is_ok(),
                &|pa, src| mem.write_all_at_addr(src, GuestAddress(pa)).is_ok(),
            );
            self.sync_irq(asserted, true);
        } else {
            self.sync_irq(self.xhci.irq_asserted(), false);
        }
    }
}

impl Suspendable for XhciNetAdapter {
    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(())
    }
    fn restore(&mut self, _data: AnySnapshot) -> anyhow::Result<()> {
        Ok(())
    }
    fn sleep(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn wake(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Live SM8750 GENI HS-UART (`qcom,msm-geni-serial-hs`, `/dev/ttyHS0`) backed by
/// our clean-room QCA WCN7850 (`peach`) Bluetooth 5.4 H4 + IBS HCI controller.
struct BtGeniUartAdapter {
    uart: Sm8750BtGeniUart,
    mem: GuestMemory,
    irq_evt: IrqLevelEvent,
    last_irq: bool,
    log_budget: u32,
}

impl BtGeniUartAdapter {
    fn new(uart: Sm8750BtGeniUart, mem: GuestMemory, irq_evt: IrqLevelEvent) -> Self {
        Self {
            uart,
            mem,
            irq_evt,
            last_irq: false,
            log_budget: 24,
        }
    }

    fn sync_irq(&mut self, asserted: bool, force_retrigger: bool) {
        if asserted && (!self.last_irq || force_retrigger) {
            let _ = self.irq_evt.trigger();
        }
        self.last_irq = asserted;
    }
}

impl BusDevice for BtGeniUartAdapter {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::MbiFrame.into()
    }

    fn debug_label(&self) -> String {
        self.uart.debug_label().to_string()
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let width = width_from_len(data.len());
        let val = self.uart.read(info.offset, width);
        write_le_value(val, data);
        self.sync_irq(self.uart.irq_asserted(), false);
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        let width = width_from_len(data.len());
        let val = read_le_value(data);
        let prev_cmds = self.uart.hci().total_hci_cmds;
        let prev_tx = self.uart.hci().total_tx_bytes;
        let prev_rx = self.uart.total_rx_bytes;
        self.uart.write(info.offset, width, val);
        let mem = &self.mem;
        let asserted = self.uart.pump(
            &|pa, dst| mem.read_exact_at_addr(dst, GuestAddress(pa)).is_ok(),
            &|pa, src| mem.write_all_at_addr(src, GuestAddress(pa)).is_ok(),
        );
        let got_cmd = self.uart.hci().total_hci_cmds > prev_cmds;
        let got_tx = self.uart.hci().total_tx_bytes > prev_tx;
        let got_rx = self.uart.total_rx_bytes > prev_rx;
        let is_xfer_reg = matches!(
            info.offset,
            0x0258 | 0x0600 | 0x0630 | 0x0700 | 0x0c30..=0x0c58 | 0x0d30..=0x0d58
        );
        let is_bt_fw_chunk = self.uart.hci().last_hci_opcode == 0xfc00
            && matches!(self.uart.hci().last_hci_sub, 0x01 | 0x1e);
        if ((!is_bt_fw_chunk && (got_cmd || got_tx || got_rx)) || is_xfer_reg)
            && self.log_budget > 0
        {
            self.log_budget -= 1;
            base::info!(
                "[silicavm-bt] W off={:#x} val={:#x} tx=({}:{:02x?}) rx=({}:{:02x?}) cmds={} op={:#06x} sub={:#04x} irq={}",
                info.offset,
                val,
                self.uart.hci().last_tx_len,
                &self.uart.hci().last_tx_head[..self.uart.hci().last_tx_len.min(8)],
                self.uart.last_rx_len,
                &self.uart.last_rx_head[..self.uart.last_rx_len.min(16)],
                self.uart.hci().total_hci_cmds,
                self.uart.hci().last_hci_opcode,
                self.uart.hci().last_hci_sub,
                asserted
            );
        }
        self.sync_irq(
            asserted,
            got_cmd
                || got_tx
                || got_rx
                || matches!(
                    info.offset,
                    0x0604 | 0x0634 | 0x0c3c | 0x0c58 | 0x0d3c | 0x0d58
                ),
        );
    }
}

impl Suspendable for BtGeniUartAdapter {
    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(())
    }
    fn restore(&mut self, _data: AnySnapshot) -> anyhow::Result<()> {
        Ok(())
    }
    fn sleep(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn wake(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Shared MMIO window adapter for SM8750 PCIe0 Root Complex + WCN7851 Endpoint.
struct WlanPeachWindowAdapter {
    label: &'static str,
    region: WlanMmioRegion,
    dev: Arc<Mutex<Sm8750WlanPeach>>,
    mem: GuestMemory,
    msi_evts: Arc<Vec<IrqEdgeEvent>>,
    log_budget: u32,
}

impl WlanPeachWindowAdapter {
    fn new(
        label: &'static str,
        region: WlanMmioRegion,
        dev: Arc<Mutex<Sm8750WlanPeach>>,
        mem: GuestMemory,
        msi_evts: Arc<Vec<IrqEdgeEvent>>,
        log_budget: u32,
    ) -> Self {
        Self {
            label,
            region,
            dev,
            mem,
            msi_evts,
            log_budget,
        }
    }

    fn flush_msis(&self, mask: u32) {
        if mask == 0 {
            return;
        }
        for vec_idx in 0..self.msi_evts.len() {
            if (mask & (1u32 << vec_idx)) != 0 {
                if let Err(e) = self.msi_evts[vec_idx].trigger() {
                    base::warn!("[silicavm-wlan] MSI vec {vec_idx} trigger failed: {e}");
                }
            }
        }
    }
}

impl BusDevice for WlanPeachWindowAdapter {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::MbiFrame.into()
    }

    fn debug_label(&self) -> String {
        self.label.to_owned()
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let width = width_from_len(data.len());
        let (val, msi_mask) = {
            let mut dev = self.dev.lock();
            let v = dev.read(self.region, info.offset, width);
            let m = dev.take_pending_msi_mask();
            (v, m)
        };
        if self.log_budget > 0 {
            self.log_budget -= 1;
            base::info!(
                "[silicavm-wlan] R {} off={:#x} len={} -> {:#x}",
                self.label,
                info.offset,
                data.len(),
                val
            );
        }
        write_le_value(val, data);
        self.flush_msis(msi_mask);
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        let width = width_from_len(data.len());
        let val = read_le_value(data);
        let mem = self.mem.clone();
        let read_mem = |gpa: u64, dst: &mut [u8]| -> bool {
            mem.read_exact_at_addr(dst, GuestAddress(gpa)).is_ok()
        };
        let write_mem = |gpa: u64, src: &[u8]| -> bool {
            mem.write_all_at_addr(src, GuestAddress(gpa)).is_ok()
        };
        let (msi_mask, traces) = {
            let mut dev = self.dev.lock();
            dev.write_with_dma(self.region, info.offset, width, val, &read_mem, &write_mem);
            (dev.take_pending_msi_mask(), dev.drain_traces())
        };
        if self.log_budget > 0 {
            self.log_budget -= 1;
            base::info!(
                "[silicavm-wlan] W {} off={:#x} len={} val={:#x}",
                self.label,
                info.offset,
                data.len(),
                val
            );
        }
        for t in traces {
            base::info!("[silicavm-wlan] {t}");
        }
        self.flush_msis(msi_mask);
    }
}

impl Suspendable for WlanPeachWindowAdapter {
    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(())
    }
    fn restore(&mut self, _data: AnySnapshot) -> anyhow::Result<()> {
        Ok(())
    }
    fn sleep(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn wake(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Live Adreno 830 + Gen8 GMU HFI adapter: walks `kgsl-smmu` ARM64 LPAE page tables
/// zero-copy, drains `CMDQ` / per-context queues in ~15 µs on the guest vCPU, and offloads
/// native Adreno 830 execution to a dedicated asynchronous host GPU worker thread backed by
/// an LRU pool of isolated per-`ttbr0` `silicavm-ctl kgsl-worker` processes (eliminating
/// VBO rebind thrashing between `SurfaceFlinger` and foreground apps).
struct GpuMirrorSyncState {
    last_ttbr0: u64,
    page_hashes: HashMap<u64, [u64; 4]>,
    wr_pages: Vec<(u64, u64, [u64; 4])>,
    spans_buf: Vec<(u64, u64, u64, bool)>,
    submit_count: u64,
}

impl Default for GpuMirrorSyncState {
    fn default() -> Self {
        Self {
            last_ttbr0: 0,
            page_hashes: HashMap::with_capacity(8192),
            wr_pages: Vec::with_capacity(8192),
            spans_buf: Vec::with_capacity(1024),
            submit_count: 0,
        }
    }
}

const KGSL_IPC_MAGIC_INIT: u32 = 0x5356_4B57; // "SVKW"
const KGSL_IPC_MAGIC_EXEC: u32 = 0x5356_4B45; // "SVKE"
const KGSL_IPC_SPANS_UNCHANGED: u32 = u32::MAX;
const MAX_KGSL_WORKERS: usize = 4;
const KGSL_PRIMARY_WORKER_VBO_GIB: u64 = 64;
const KGSL_SECONDARY_WORKER_VBO_GIB: u64 = 32;
const KGSL_WORKER_IO_TIMEOUT_SECS: libc::time_t = 10;

struct KgslWorkerReply {
    host_ts: u32,
    rebound: usize,
    missed: usize,
    svm_cnt: usize,
    svm_mb: usize,
    vbo_ent: usize,
    vbo_mb: usize,
    chunks: usize,
    ctxs: usize,
    in_us: u128,
    gpu_us: u128,
    out_us: u128,
}

struct KgslWorkerClient {
    slot: usize,
    child: std::process::Child,
    ipc_fd: i32,
    last_sent_ttbr0: u64,
    last_sent_spans: Vec<(u64, u64, u64, bool)>,
    tx_buf: Vec<u8>,
}

impl Drop for KgslWorkerClient {
    fn drop(&mut self) {
        if self.ipc_fd >= 0 {
            unsafe {
                libc::close(self.ipc_fd);
            }
            self.ipc_fd = -1;
        }
        // If the worker is wedged inside a hung kernel ioctl or didn't exit promptly on EOF,
        // terminate it so its sparse VBO / KGSL context does not linger behind replacement lanes.
        for _ in 0..10 {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl KgslWorkerClient {
    fn write_all_fd(fd: i32, mut buf: &[u8]) -> std::io::Result<()> {
        while !buf.is_empty() {
            let rc = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "kgsl-worker IPC short write",
                ));
            }
            buf = &buf[rc as usize..];
        }
        Ok(())
    }

    fn read_exact_fd(fd: i32, mut buf: &mut [u8]) -> std::io::Result<()> {
        while !buf.is_empty() {
            let rc = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "kgsl-worker IPC closed",
                ));
            }
            buf = &mut buf[rc as usize..];
        }
        Ok(())
    }

    fn set_timeouts(fd: i32, secs: libc::time_t) {
        let tv = libc::timeval {
            tv_sec: secs,
            tv_usec: 0,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
    }

    fn send_init_with_fds(fd: i32, payload: &[u8], fds: &[i32]) -> std::io::Result<()> {
        let fds_bytes = fds.len() * std::mem::size_of::<i32>();
        let cmsg_space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) } as usize;
        let mut cmsg_buf = vec![0u8; cmsg_space];

        let mut iov = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cmsg_buf.len() as _;

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return Err(std::io::Error::other("CMSG_FIRSTHDR returned null"));
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as _;
            let dst = libc::CMSG_DATA(cmsg) as *mut i32;
            for (i, &raw) in fds.iter().enumerate() {
                std::ptr::write_unaligned(dst.add(i), raw);
            }
            loop {
                let rc = libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL);
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(());
            }
        }
    }

    fn find_ctl_bin() -> Option<std::path::PathBuf> {
        if let Ok(p) = std::env::var("SILICAVM_CTL_BIN") {
            let pb = std::path::PathBuf::from(p);
            if pb.is_file() {
                return Some(pb);
            }
        }
        let default = std::path::PathBuf::from("/data/local/tmp/silicavm/silicavm-ctl-android-arm64");
        if default.is_file() {
            return Some(default);
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sib = dir.join("silicavm-ctl-android-arm64");
                if sib.is_file() {
                    return Some(sib);
                }
            }
        }
        None
    }

    fn spawn(
        slot: usize,
        mem: &GuestMemory,
        initial_ttbr0: u64,
        vbo_gib_cap: u64,
    ) -> Result<Self, String> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixListener;

        let bin = Self::find_ctl_bin().ok_or_else(|| "silicavm-ctl-android-arm64 not found".to_string())?;
        let sock_path = format!(
            "/data/local/tmp/silicavm/kgsl-w{}-{}.sock",
            std::process::id(),
            slot
        );
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| format!("bind {sock_path} failed: {e}"))?;
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));

        // Spawn WITHOUT `pre_exec` so Rust uses `posix_spawn`/`vfork` instead of `fork()`ing
        // the 26.5 GiB crosvm address space.
        let mut child = match std::process::Command::new(&bin)
            .arg("kgsl-worker")
            .arg("--socket")
            .arg(&sock_path)
            .arg("--vbo-gib")
            .arg(vbo_gib_cap.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_file(&sock_path);
                return Err(format!("spawn {} kgsl-worker failed: {e}", bin.display()));
            }
        };

        // Wait up to 5 seconds for the worker to connect, then unlink the socket path immediately.
        let _ = listener.set_nonblocking(true);
        let accept_deadline = Instant::now() + std::time::Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= accept_deadline {
                        let _ = std::fs::remove_file(&sock_path);
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(format!("timed out waiting for kgsl-worker W{slot} to connect"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&sock_path);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("accept kgsl-worker W{slot} failed: {e}"));
                }
            }
        };
        let _ = std::fs::remove_file(&sock_path);
        let _ = stream.set_nonblocking(false);
        let parent_fd = stream.into_raw_fd();

        // Collect unique memfd descriptors and region metadata.
        let mut unique_fds: Vec<i32> = Vec::new();
        let mut region_entries: Vec<(u64, u64, u64, u32)> = Vec::new();
        for r in mem.regions() {
            if r.size < 4096 {
                continue;
            }
            let raw = r.shm.as_raw_descriptor();
            let fd_idx = match unique_fds.iter().position(|&f| f == raw) {
                Some(i) => i as u32,
                None => {
                    if unique_fds.len() >= 16 {
                        continue;
                    }
                    unique_fds.push(raw);
                    (unique_fds.len() - 1) as u32
                }
            };
            region_entries.push((r.guest_addr.0, r.shm_offset, r.size as u64, fd_idx));
        }

        let mut init_buf = Vec::with_capacity(12 + region_entries.len() * 32);
        init_buf.extend_from_slice(&KGSL_IPC_MAGIC_INIT.to_le_bytes());
        init_buf.extend_from_slice(&(unique_fds.len() as u32).to_le_bytes());
        init_buf.extend_from_slice(&(region_entries.len() as u32).to_le_bytes());
        for &(gpa, shm_off, sz, fd_idx) in &region_entries {
            init_buf.extend_from_slice(&gpa.to_le_bytes());
            init_buf.extend_from_slice(&shm_off.to_le_bytes());
            init_buf.extend_from_slice(&sz.to_le_bytes());
            init_buf.extend_from_slice(&fd_idx.to_le_bytes());
            init_buf.extend_from_slice(&0u32.to_le_bytes());
        }

        let worker = Self {
            slot,
            child,
            ipc_fd: parent_fd,
            last_sent_ttbr0: 0,
            last_sent_spans: Vec::with_capacity(1024),
            tx_buf: Vec::with_capacity(32768),
        };
        Self::set_timeouts(parent_fd, 15);
        Self::send_init_with_fds(parent_fd, &init_buf, &unique_fds)
            .map_err(|e| format!("send init SCM_RIGHTS failed: {e}"))?;

        let mut rep = [0u8; 48];
        Self::read_exact_fd(parent_fd, &mut rep)
            .map_err(|e| format!("read init reply failed: {e}"))?;
        let status = u32::from_le_bytes(rep[0..4].try_into().unwrap());
        let vbo_cnt = u32::from_le_bytes(rep[4..8].try_into().unwrap());
        let vbo_gib = u32::from_le_bytes(rep[8..12].try_into().unwrap());
        let coherent = u32::from_le_bytes(rep[12..16].try_into().unwrap()) != 0;
        let vbo_base = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let vbo_end = u64::from_le_bytes(rep[24..32].try_into().unwrap());
        let flags = u64::from_le_bytes(rep[32..40].try_into().unwrap());
        let err_len = u32::from_le_bytes(rep[40..44].try_into().unwrap()) as usize;
        let mut err_buf = vec![0u8; err_len.min(4096)];
        if !err_buf.is_empty() {
            let _ = Self::read_exact_fd(parent_fd, &mut err_buf);
        }
        if status != 0 {
            return Err(format!(
                "kgsl-worker init error: {}",
                String::from_utf8_lossy(&err_buf)
            ));
        }

        Self::set_timeouts(parent_fd, KGSL_WORKER_IO_TIMEOUT_SECS);
        base::info!(
            "[silicavm-gpu] spawned isolated KGSL worker W{} (pid={}, arena={:#x}..{:#x}, vbos={} ({} GiB), flags={:#x}, coherent={}, ttbr0={:#x})",
            slot,
            worker.child.id(),
            vbo_base,
            vbo_end,
            vbo_cnt,
            vbo_gib,
            flags,
            coherent,
            initial_ttbr0,
        );
        Ok(worker)
    }

    fn exec_ibs(
        &mut self,
        ctxt_id: u32,
        ctx_flags: u32,
        pt_ttbr0: u64,
        min_va: u64,
        max_va: u64,
        ibs: &[(u64, u32)],
        spans: &[(u64, u64, u64, bool)],
    ) -> Result<KgslWorkerReply, (bool, String)> {
        let unchanged = self.last_sent_ttbr0 == pt_ttbr0 && self.last_sent_spans.as_slice() == spans;
        let num_spans_wire = if unchanged {
            KGSL_IPC_SPANS_UNCHANGED
        } else {
            spans.len() as u32
        };

        self.tx_buf.clear();
        self.tx_buf.extend_from_slice(&KGSL_IPC_MAGIC_EXEC.to_le_bytes());
        self.tx_buf.extend_from_slice(&ctxt_id.to_le_bytes());
        self.tx_buf.extend_from_slice(&ctx_flags.to_le_bytes());
        self.tx_buf.extend_from_slice(&(ibs.len() as u32).to_le_bytes());
        self.tx_buf.extend_from_slice(&num_spans_wire.to_le_bytes());
        self.tx_buf.extend_from_slice(&0u32.to_le_bytes());
        self.tx_buf.extend_from_slice(&pt_ttbr0.to_le_bytes());
        self.tx_buf.extend_from_slice(&min_va.to_le_bytes());
        self.tx_buf.extend_from_slice(&max_va.to_le_bytes());
        for &(addr, sz) in ibs {
            self.tx_buf.extend_from_slice(&addr.to_le_bytes());
            self.tx_buf.extend_from_slice(&u64::from(sz).to_le_bytes());
        }
        if !unchanged {
            for &(va, pa, sz, wr) in spans {
                self.tx_buf.extend_from_slice(&va.to_le_bytes());
                self.tx_buf.extend_from_slice(&pa.to_le_bytes());
                let sz_wr = (sz & !1u64) | u64::from(wr);
                self.tx_buf.extend_from_slice(&sz_wr.to_le_bytes());
            }
        }

        if let Err(e) = Self::write_all_fd(self.ipc_fd, &self.tx_buf) {
            return Err((true, format!("worker W{} write failed: {e}", self.slot)));
        }
        let mut rep = [0u8; 72];
        if let Err(e) = Self::read_exact_fd(self.ipc_fd, &mut rep) {
            return Err((true, format!("worker W{} read failed: {e}", self.slot)));
        }
        let status = u32::from_le_bytes(rep[0..4].try_into().unwrap());
        let host_ts = u32::from_le_bytes(rep[4..8].try_into().unwrap());
        let rebound = u32::from_le_bytes(rep[8..12].try_into().unwrap()) as usize;
        let missed = u32::from_le_bytes(rep[12..16].try_into().unwrap()) as usize;
        let svm_cnt = u32::from_le_bytes(rep[16..20].try_into().unwrap()) as usize;
        let svm_mb = u32::from_le_bytes(rep[20..24].try_into().unwrap()) as usize;
        let vbo_ent = u32::from_le_bytes(rep[24..28].try_into().unwrap()) as usize;
        let vbo_mb = u32::from_le_bytes(rep[28..32].try_into().unwrap()) as usize;
        let chunks = u32::from_le_bytes(rep[32..36].try_into().unwrap()) as usize;
        let ctxs = u32::from_le_bytes(rep[36..40].try_into().unwrap()) as usize;
        let in_us = u64::from_le_bytes(rep[40..48].try_into().unwrap()) as u128;
        let gpu_us = u64::from_le_bytes(rep[48..56].try_into().unwrap()) as u128;
        let out_us = u64::from_le_bytes(rep[56..64].try_into().unwrap()) as u128;
        let err_len = u32::from_le_bytes(rep[64..68].try_into().unwrap()) as usize;
        let mut err_buf = vec![0u8; err_len.min(4096)];
        if !err_buf.is_empty() {
            if let Err(e) = Self::read_exact_fd(self.ipc_fd, &mut err_buf) {
                return Err((true, format!("worker W{} read err failed: {e}", self.slot)));
            }
        }
        if !unchanged {
            self.last_sent_ttbr0 = pt_ttbr0;
            self.last_sent_spans.clear();
            self.last_sent_spans.extend_from_slice(spans);
        }
        if status != 0 {
            return Err((
                false,
                format!(
                    "worker W{}: {}",
                    self.slot,
                    String::from_utf8_lossy(&err_buf)
                ),
            ));
        }
        Ok(KgslWorkerReply {
            host_ts,
            rebound,
            missed,
            svm_cnt,
            svm_mb,
            vbo_ent,
            vbo_mb,
            chunks,
            ctxs,
            in_us,
            gpu_us,
            out_us,
        })
    }
}

struct WorkerLaneHandle {
    tx: std::sync::mpsc::Sender<LaneMsg>,
    alive: Arc<AtomicBool>,
    pending_jobs: Arc<AtomicUsize>,
    vbo_gib: u64,
    assigned_ttbr0: u64,
    last_used_seq: u64,
}

enum LaneMsg {
    Exec {
        cmd: PendingGmuCmd,
        gmu_ttbr0: u64,
        gmu_tcr: u32,
    },
    SyncBarrier(Arc<(std::sync::Mutex<bool>, Condvar)>),
}

struct KgslLanePool {
    lanes: Vec<WorkerLaneHandle>,
    ttbr0_hits: HashMap<u64, u64>,
    seq: u64,
    next_slot: usize,
    spawn_disabled: bool,
}

impl Default for KgslLanePool {
    fn default() -> Self {
        Self {
            lanes: Vec::with_capacity(MAX_KGSL_WORKERS),
            ttbr0_hits: HashMap::with_capacity(64),
            seq: 0,
            next_slot: 0,
            spawn_disabled: std::env::var("SILICAVM_GPU_SINGLE_PROC")
                .map(|v| v == "1")
                .unwrap_or(false),
        }
    }
}

impl KgslLanePool {
    fn retire_cmd_and_signal(
        inner: &Arc<std::sync::Mutex<Adreno830MmioProxy>>,
        mem: &GuestMemory,
        smmu: &Arc<std::sync::Mutex<SmmuSharedState>>,
        irq: &Option<Arc<IrqLevelEvent>>,
        cmd: &PendingGmuCmd,
        gmu_ttbr0: u64,
        gmu_tcr: u32,
    ) {
        let retired_irq = if let Ok(mut guard) = inner.lock() {
            let ok = guard.retire_pending_cmd(
                cmd,
                |iova| {
                    let pa = SmmuSharedState::walk_ttbr0(gmu_ttbr0, gmu_tcr, iova, &|p| {
                        read_guest_u64(mem, p)
                    })?;
                    let mut b = [0u8; 4];
                    mem.read_exact_at_addr(&mut b, GuestAddress(pa)).ok()?;
                    Some(u32::from_le_bytes(b))
                },
                |iova, val| {
                    let Some(pa) = SmmuSharedState::walk_ttbr0(gmu_ttbr0, gmu_tcr, iova, &|p| {
                        read_guest_u64(mem, p)
                    }) else {
                        return false;
                    };
                    mem.write_all_at_addr(&val.to_le_bytes(), GuestAddress(pa))
                        .is_ok()
                },
                |gpuaddr, val| {
                    let Ok(st) = smmu.lock() else {
                        return false;
                    };
                    let Some((_, pa)) =
                        st.translate_iova(None, gpuaddr, |p| read_guest_u64(mem, p))
                    else {
                        return false;
                    };
                    mem.write_all_at_addr(&val.to_le_bytes(), GuestAddress(pa))
                        .is_ok()
                },
            );
            ok && guard.hfi_irq_pending()
        } else {
            false
        };
        if retired_irq {
            if let Some(ref evt) = irq {
                let _ = evt.trigger();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_lane(
        slot: usize,
        vbo_gib: u64,
        mem: GuestMemory,
        inner: Arc<std::sync::Mutex<Adreno830MmioProxy>>,
        smmu: Arc<std::sync::Mutex<SmmuSharedState>>,
        irq: Option<Arc<IrqLevelEvent>>,
        submit_counter: Arc<std::sync::atomic::AtomicU64>,
        err_counter: Arc<std::sync::atomic::AtomicU64>,
        initial_ttbr0: u64,
        seq: u64,
    ) -> Result<WorkerLaneHandle, String> {
        let mut client = KgslWorkerClient::spawn(slot, &mem, initial_ttbr0, vbo_gib)?;
        let (tx, rx) = std::sync::mpsc::channel::<LaneMsg>();
        let alive = Arc::new(AtomicBool::new(true));
        let alive_worker = Arc::clone(&alive);
        let pending_jobs = Arc::new(AtomicUsize::new(0));
        let pending_worker = Arc::clone(&pending_jobs);

        let _ = std::thread::Builder::new()
            .name(format!("silicavm-gpu-w{slot}"))
            .spawn(move || {
                let mut spans_buf: Vec<(u64, u64, u64, bool)> = Vec::with_capacity(1024);
                while let Ok(msg) = rx.recv() {
                    match msg {
                        LaneMsg::SyncBarrier(pair) => {
                            let (lock, cvar) = &*pair;
                            if let Ok(mut done) = lock.lock() {
                                *done = true;
                                cvar.notify_all();
                            }
                        }
                        LaneMsg::Exec {
                            cmd,
                            gmu_ttbr0,
                            gmu_tcr,
                        } => {
                            let mut died = false;
                            if cmd.msg_id == 130 && !cmd.ibs.is_empty() && cmd.pt_ttbr0 != 0 {
                                let t_start = Instant::now();
                                let ib0 = cmd.ibs[0];
                                let tsz = if SmmuSharedState::walk_table(
                                    cmd.pt_ttbr0,
                                    25,
                                    ib0.0,
                                    &|p| read_guest_u64(&mem, p),
                                )
                                .is_some()
                                {
                                    Some(25u32)
                                } else if SmmuSharedState::walk_table(
                                    cmd.pt_ttbr0,
                                    16,
                                    ib0.0,
                                    &|p| read_guest_u64(&mem, p),
                                )
                                .is_some()
                                {
                                    Some(16u32)
                                } else {
                                    None
                                };

                                let exec_res = if let Some(tsz) = tsz {
                                    SmmuSharedState::enumerate_table_spans_zero_copy_into(
                                        cmd.pt_ttbr0,
                                        tsz,
                                        &|pa, f| {
                                            if let Ok(vslice) =
                                                mem.get_slice_at_addr(GuestAddress(pa), 4096)
                                            {
                                                let page = unsafe {
                                                    &*(vslice.as_ptr() as *const [u8; 4096])
                                                };
                                                f(page);
                                            }
                                        },
                                        &mut spans_buf,
                                    );
                                    if spans_buf.is_empty() {
                                        Err((
                                            false,
                                            format!(
                                                "0 pages in ttbr0={:#x} (tsz={tsz})",
                                                cmd.pt_ttbr0
                                            ),
                                        ))
                                    } else {
                                        let min_va = spans_buf.first().map(|p| p.0).unwrap_or(0);
                                        let max_va =
                                            spans_buf.last().map(|p| p.0 + p.2).unwrap_or(0);
                                        let mut ib_head = [0u32; 4];
                                        if let Some(ib_pa) = SmmuSharedState::walk_table(
                                            cmd.pt_ttbr0,
                                            tsz,
                                            ib0.0,
                                            &|p| read_guest_u64(&mem, p),
                                        ) {
                                            let mut raw = [0u8; 16];
                                            if mem
                                                .read_exact_at_addr(&mut raw, GuestAddress(ib_pa))
                                                .is_ok()
                                            {
                                                for j in 0..4 {
                                                    ib_head[j] = u32::from_le_bytes(
                                                        raw[j * 4..(j + 1) * 4].try_into().unwrap(),
                                                    );
                                                }
                                            }
                                        }
                                        let walk_us = t_start.elapsed().as_micros();
                                        client
                                            .exec_ibs(
                                                cmd.ctxt_id,
                                                cmd.ctx_flags,
                                                cmd.pt_ttbr0,
                                                min_va,
                                                max_va,
                                                &cmd.ibs,
                                                &spans_buf,
                                            )
                                            .map(|rep| (rep, min_va, max_va, ib_head, walk_us))
                                    }
                                } else {
                                    Err((
                                        false,
                                        format!(
                                            "ib0={:#x} unmapped in ttbr0={:#x}",
                                            ib0.0, cmd.pt_ttbr0
                                        ),
                                    ))
                                };

                                match exec_res {
                                    Ok((rep, min_va, max_va, head, walk_us)) => {
                                        let n = submit_counter.fetch_add(1, Ordering::Relaxed) + 1;
                                        if n <= 8 || n % 2000 == 0 {
                                            base::info!(
                                                "[silicavm-gpu] EXEC OK #{} [W{}] ttbr0={:#x} ctxt={} flags={:#x} guest_ts={} host_ts={} ibs={} ib0={:#x} bytes={} in={} out=0 miss={} t={}us/{}us/{}us va={:#x}..{:#x} svm={}/{}MB vbo={}/{}MB chunks={} ctxs={} head=[{:#x},{:#x},{:#x},{:#x}]",
                                                n,
                                                slot,
                                                cmd.pt_ttbr0,
                                                cmd.ctxt_id,
                                                cmd.ctx_flags,
                                                cmd.timestamp,
                                                rep.host_ts,
                                                cmd.ibs.len(),
                                                ib0.0,
                                                ib0.1,
                                                rep.rebound,
                                                rep.missed,
                                                walk_us + rep.in_us,
                                                rep.gpu_us,
                                                rep.out_us,
                                                min_va,
                                                max_va,
                                                rep.svm_cnt,
                                                rep.svm_mb,
                                                rep.vbo_ent,
                                                rep.vbo_mb,
                                                rep.chunks,
                                                rep.ctxs,
                                                head[0],
                                                head[1],
                                                head[2],
                                                head[3],
                                            );
                                        }
                                    }
                                    Err((fatal_ipc, msg)) => {
                                        let ec = err_counter.fetch_add(1, Ordering::Relaxed) + 1;
                                        if ec <= 16 || ec % 100 == 0 {
                                            base::warn!(
                                                "[silicavm-gpu] EXEC ERR #{} [W{}] ttbr0={:#x} ctxt={} flags={:#x} guest_ts={} ib0={:#x} bytes={}: {}",
                                                ec,
                                                slot,
                                                cmd.pt_ttbr0,
                                                cmd.ctxt_id,
                                                cmd.ctx_flags,
                                                cmd.timestamp,
                                                ib0.0,
                                                ib0.1,
                                                msg
                                            );
                                        }
                                        if fatal_ipc {
                                            died = true;
                                        }
                                    }
                                }
                            }

                            Self::retire_cmd_and_signal(
                                &inner, &mem, &smmu, &irq, &cmd, gmu_ttbr0, gmu_tcr,
                            );
                            pending_worker.fetch_sub(1, Ordering::AcqRel);
                            if died {
                                alive_worker.store(false, Ordering::Release);
                                break;
                            }
                        }
                    }
                }
                alive_worker.store(false, Ordering::Release);
                // Drain any commands or barriers still queued in `rx` so guest fence timestamps
                // and dispatcher barriers NEVER deadlock if a worker process exits or times out.
                while let Ok(msg) = rx.try_recv() {
                    match msg {
                        LaneMsg::SyncBarrier(pair) => {
                            let (lock, cvar) = &*pair;
                            if let Ok(mut done) = lock.lock() {
                                *done = true;
                                cvar.notify_all();
                            }
                        }
                        LaneMsg::Exec {
                            cmd,
                            gmu_ttbr0,
                            gmu_tcr,
                        } => {
                            Self::retire_cmd_and_signal(
                                &inner, &mem, &smmu, &irq, &cmd, gmu_ttbr0, gmu_tcr,
                            );
                            pending_worker.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                }
                drop(client);
            });

        Ok(WorkerLaneHandle {
            tx,
            alive,
            pending_jobs,
            vbo_gib,
            assigned_ttbr0: initial_ttbr0,
            last_used_seq: seq,
        })
    }

    /// Wait until all in-flight and queued commands on `lane` have retired so that its
    /// previous `ttbr0` can NEVER run concurrently on two separate host KGSL contexts.
    fn drain_lane(lane: &WorkerLaneHandle) -> bool {
        if lane.pending_jobs.load(Ordering::Acquire) == 0 {
            return lane.alive.load(Ordering::Acquire);
        }
        let pair = Arc::new((std::sync::Mutex::new(false), Condvar::new()));
        if lane.tx.send(LaneMsg::SyncBarrier(Arc::clone(&pair))).is_err() {
            lane.alive.store(false, Ordering::Release);
            return false;
        }
        let deadline = Instant::now() + std::time::Duration::from_secs(11);
        let (lock, cvar) = &*pair;
        if let Ok(mut done) = lock.lock() {
            while !*done {
                if !lane.alive.load(Ordering::Acquire) || Instant::now() >= deadline {
                    break;
                }
                match cvar.wait_timeout(done, std::time::Duration::from_millis(250)) {
                    Ok((g, _)) => done = g,
                    Err(_) => return false,
                }
            }
            return *done && lane.alive.load(Ordering::Acquire);
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn select_lane(
        &mut self,
        mem: &GuestMemory,
        inner: &Arc<std::sync::Mutex<Adreno830MmioProxy>>,
        smmu: &Arc<std::sync::Mutex<SmmuSharedState>>,
        irq: &Option<Arc<IrqLevelEvent>>,
        submit_counter: &Arc<std::sync::atomic::AtomicU64>,
        err_counter: &Arc<std::sync::atomic::AtomicU64>,
        pt_ttbr0: u64,
    ) -> Option<usize> {
        self.seq = self.seq.wrapping_add(1).max(1);
        let cur_seq = self.seq;
        let _ = self
            .ttbr0_hits
            .entry(pt_ttbr0)
            .and_modify(|h| *h = h.saturating_add(1))
            .or_insert(1);

        for _attempt in 0..2 {
            self.lanes.retain(|l| l.alive.load(Ordering::Acquire));

            if let Some(idx) = self.lanes.iter().position(|l| l.assigned_ttbr0 == pt_ttbr0) {
                self.lanes[idx].last_used_seq = cur_seq;
                return Some(idx);
            }
            if self.spawn_disabled {
                return None;
            }

            if self.lanes.len() < MAX_KGSL_WORKERS {
                let slot = self.next_slot;
                self.next_slot += 1;
                let has_primary_vbo = self
                    .lanes
                    .iter()
                    .any(|l| l.vbo_gib >= KGSL_PRIMARY_WORKER_VBO_GIB);
                let vbo_gib = if has_primary_vbo {
                    KGSL_SECONDARY_WORKER_VBO_GIB
                } else {
                    KGSL_PRIMARY_WORKER_VBO_GIB
                };
                match Self::spawn_lane(
                    slot,
                    vbo_gib,
                    mem.clone(),
                    Arc::clone(inner),
                    Arc::clone(smmu),
                    irq.clone(),
                    Arc::clone(submit_counter),
                    Arc::clone(err_counter),
                    pt_ttbr0,
                    cur_seq,
                ) {
                    Ok(lane) => {
                        self.lanes.push(lane);
                        return Some(self.lanes.len() - 1);
                    }
                    Err(e) => {
                        base::warn!("[silicavm-gpu] isolated KGSL worker unavailable ({e}); using in-process mirror");
                        self.spawn_disabled = true;
                        return None;
                    }
                }
            }

            // Permanently pin the worker holding the #1 highest-hit `ttbr0` (SurfaceFlinger) so
            // it is NEVER evicted when multiple foreground/background apps rotate through W1..W3.
            let pinned_idx = self
                .lanes
                .iter()
                .enumerate()
                .max_by_key(|&(_, l)| self.ttbr0_hits.get(&l.assigned_ttbr0).copied().unwrap_or(0))
                .map(|(i, _)| i);

            // Prefer evicting an idle non-pinned lane (`pending_jobs == 0`) first to avoid any
            // stall; if all non-pinned lanes are busy, drain the LRU lane before reassigning it
            // so the evicted `ttbr0` can NEVER run concurrently on two separate host contexts.
            let idle_lru = self
                .lanes
                .iter()
                .enumerate()
                .filter(|&(i, l)| {
                    (Some(i) != pinned_idx || self.lanes.len() == 1)
                        && l.pending_jobs.load(Ordering::Acquire) == 0
                })
                .min_by_key(|&(_, l)| l.last_used_seq)
                .map(|(i, _)| i);

            let victim_idx = idle_lru.or_else(|| {
                self.lanes
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| Some(i) != pinned_idx || self.lanes.len() == 1)
                    .min_by_key(|&(_, l)| l.last_used_seq)
                    .map(|(i, _)| i)
            });

            if let Some(idx) = victim_idx {
                if !Self::drain_lane(&self.lanes[idx]) {
                    // Lane died or wedged during drain; remove it and retry spawning a fresh one.
                    self.lanes[idx].alive.store(false, Ordering::Release);
                    continue;
                }
                self.lanes[idx].assigned_ttbr0 = pt_ttbr0;
                self.lanes[idx].last_used_seq = cur_seq;
                return Some(idx);
            }
        }
        None
    }

    fn sync_all_lanes(&mut self) {
        self.lanes.retain(|l| l.alive.load(Ordering::Acquire));
        let mut barriers = Vec::with_capacity(self.lanes.len());
        for lane in &self.lanes {
            let pair = Arc::new((std::sync::Mutex::new(false), Condvar::new()));
            if lane.tx.send(LaneMsg::SyncBarrier(Arc::clone(&pair))).is_ok() {
                barriers.push(pair);
            }
        }
        for pair in barriers {
            let (lock, cvar) = &*pair;
            if let Ok(mut done) = lock.lock() {
                while !*done {
                    match cvar.wait_timeout(done, std::time::Duration::from_secs(3)) {
                        Ok((g, res)) => {
                            done = g;
                            if res.timed_out() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    }
}

enum GpuWorkerMsg {
    ExecCmd {
        cmd: PendingGmuCmd,
        gmu_ttbr0: u64,
        gmu_tcr: u32,
    },
    SyncBarrier(Arc<(std::sync::Mutex<bool>, Condvar)>),
}

struct AdrenoGpuAdapter {
    inner: Arc<std::sync::Mutex<Adreno830MmioProxy>>,
    mem: GuestMemory,
    smmu: Arc<std::sync::Mutex<SmmuSharedState>>,
    kgsl_evt: Option<Arc<IrqLevelEvent>>,
    gmu_hfi_evt: Option<Arc<IrqLevelEvent>>,
    gpu_tx: std::sync::mpsc::Sender<GpuWorkerMsg>,
    trace_budget: u32,
}

impl AdrenoGpuAdapter {
    fn new(
        inner: Adreno830MmioProxy,
        mem: GuestMemory,
        smmu: Arc<std::sync::Mutex<SmmuSharedState>>,
        kgsl_evt: Option<IrqLevelEvent>,
        gmu_hfi_evt: Option<IrqLevelEvent>,
    ) -> Self {
        let has_host_kgsl = inner.has_host_kgsl();
        let inner_arc = Arc::new(std::sync::Mutex::new(inner));
        let kgsl_evt_arc = kgsl_evt.map(Arc::new);
        let gmu_hfi_evt_arc = gmu_hfi_evt.map(Arc::new);
        let (gpu_tx, gpu_rx) = std::sync::mpsc::channel::<GpuWorkerMsg>();

        let worker_inner = inner_arc.clone();
        let worker_mem = mem.clone();
        let worker_smmu = smmu.clone();
        let worker_irq = gmu_hfi_evt_arc.clone();

        let _ = std::thread::Builder::new()
            .name("silicavm-gpu".to_string())
            .spawn(move || {
                let mut host_mirror: Option<HostKgslContextMirror> = None;
                let mut lane_pool = KgslLanePool::default();
                let mut mirror_sync = GpuMirrorSyncState::default();
                let submit_counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
                let err_counter = Arc::new(std::sync::atomic::AtomicU64::new(0));

                while let Ok(msg) = gpu_rx.recv() {
                    match msg {
                        GpuWorkerMsg::SyncBarrier(pair) => {
                            lane_pool.sync_all_lanes();
                            let (lock, cvar) = &*pair;
                            if let Ok(mut done) = lock.lock() {
                                *done = true;
                                cvar.notify_all();
                            }
                        }
                        GpuWorkerMsg::ExecCmd {
                            cmd,
                            gmu_ttbr0,
                            gmu_tcr,
                        } => {
                            let mut pending_cmd = Some(cmd);
                            if has_host_kgsl
                                && pending_cmd.as_ref().is_some_and(|c| c.pt_ttbr0 != 0)
                            {
                                for _retry in 0..2 {
                                    let ttbr0 = pending_cmd.as_ref().unwrap().pt_ttbr0;
                                    let Some(lane_idx) = lane_pool.select_lane(
                                        &worker_mem,
                                        &worker_inner,
                                        &worker_smmu,
                                        &worker_irq,
                                        &submit_counter,
                                        &err_counter,
                                        ttbr0,
                                    ) else {
                                        break;
                                    };
                                    lane_pool.lanes[lane_idx]
                                        .pending_jobs
                                        .fetch_add(1, Ordering::AcqRel);
                                    let to_send = pending_cmd.take().unwrap();
                                    match lane_pool.lanes[lane_idx].tx.send(LaneMsg::Exec {
                                        cmd: to_send,
                                        gmu_ttbr0,
                                        gmu_tcr,
                                    }) {
                                        Ok(()) => {
                                            break;
                                        }
                                        Err(std::sync::mpsc::SendError(LaneMsg::Exec {
                                            cmd: returned_cmd,
                                            ..
                                        })) => {
                                            // Lane died right before send; recover `cmd` so it is
                                            // NEVER dropped without retiring, and retry once.
                                            lane_pool.lanes[lane_idx]
                                                .pending_jobs
                                                .fetch_sub(1, Ordering::AcqRel);
                                            lane_pool.lanes[lane_idx]
                                                .alive
                                                .store(false, Ordering::Release);
                                            pending_cmd = Some(returned_cmd);
                                        }
                                        Err(_) => {
                                            lane_pool.lanes[lane_idx]
                                                .pending_jobs
                                                .fetch_sub(1, Ordering::AcqRel);
                                            lane_pool.lanes[lane_idx]
                                                .alive
                                                .store(false, Ordering::Release);
                                            break;
                                        }
                                    }
                                }
                            }
                            let Some(cmd) = pending_cmd else {
                                continue;
                            };

                            if has_host_kgsl && cmd.msg_id == 130 && !cmd.ibs.is_empty() {
                                let ib0 = cmd.ibs.first().copied().unwrap_or((0, 0));
                                match Self::execute_guest_ibs_inproc(
                                    &mut host_mirror,
                                    &mut mirror_sync,
                                    &worker_mem,
                                    cmd.ctxt_id,
                                    cmd.ctx_flags,
                                    cmd.pt_ttbr0,
                                    &cmd.ibs,
                                ) {
                                    Ok((
                                        host_ts,
                                        sin,
                                        sout,
                                        missed,
                                        min_va,
                                        max_va,
                                        head,
                                        in_us,
                                        gpu_us,
                                        out_us,
                                        stats,
                                    )) => {
                                        let n =
                                            submit_counter.fetch_add(1, Ordering::Relaxed) + 1;
                                        if n <= 8 || n % 2000 == 0 {
                                            base::info!(
                                                "[silicavm-gpu] EXEC OK #{} [inproc] ttbr0={:#x} ctxt={} flags={:#x} guest_ts={} host_ts={} ibs={} ib0={:#x} bytes={} in={} out={} miss={} t={}us/{}us/{}us va={:#x}..{:#x} svm={}/{}MB vbo={}/{}MB chunks={} ctxs={} head=[{:#x},{:#x},{:#x},{:#x}]",
                                                n,
                                                cmd.pt_ttbr0,
                                                cmd.ctxt_id,
                                                cmd.ctx_flags,
                                                cmd.timestamp,
                                                host_ts,
                                                cmd.ibs.len(),
                                                ib0.0,
                                                ib0.1,
                                                sin,
                                                sout,
                                                missed,
                                                in_us,
                                                gpu_us,
                                                out_us,
                                                min_va,
                                                max_va,
                                                stats.0,
                                                stats.1,
                                                stats.2,
                                                stats.3,
                                                stats.4,
                                                stats.5,
                                                head[0],
                                                head[1],
                                                head[2],
                                                head[3],
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        let ec = err_counter.fetch_add(1, Ordering::Relaxed) + 1;
                                        if ec <= 16 || ec % 100 == 0 {
                                            base::warn!(
                                                "[silicavm-gpu] EXEC ERR #{} [inproc] ttbr0={:#x} ctxt={} flags={:#x} guest_ts={} ib0={:#x} bytes={}: {}",
                                                ec,
                                                cmd.pt_ttbr0,
                                                cmd.ctxt_id,
                                                cmd.ctx_flags,
                                                cmd.timestamp,
                                                ib0.0,
                                                ib0.1,
                                                e
                                            );
                                        }
                                    }
                                }
                            }

                            KgslLanePool::retire_cmd_and_signal(
                                &worker_inner,
                                &worker_mem,
                                &worker_smmu,
                                &worker_irq,
                                &cmd,
                                gmu_ttbr0,
                                gmu_tcr,
                            );
                        }
                    }
                }
            });

        Self {
            inner: inner_arc,
            mem,
            smmu,
            kgsl_evt: kgsl_evt_arc,
            gmu_hfi_evt: gmu_hfi_evt_arc,
            gpu_tx,
            trace_budget: 16,
        }
    }

    /// Fallback in-process executor used only if isolated `silicavm-ctl kgsl-worker` processes
    /// are unavailable or disabled via `SILICAVM_GPU_SINGLE_PROC=1`.
    #[allow(clippy::type_complexity)]
    fn execute_guest_ibs_inproc(
        host_mirror: &mut Option<HostKgslContextMirror>,
        sync_st: &mut GpuMirrorSyncState,
        mem: &GuestMemory,
        ctxt_id: u32,
        ctx_flags: u32,
        pt_ttbr0: u64,
        ibs: &[(u64, u32)],
    ) -> Result<
        (
            u32,
            usize,
            usize,
            usize,
            u64,
            u64,
            [u32; 4],
            u128,
            u128,
            u128,
            (usize, usize, usize, usize, usize, usize),
        ),
        String,
    > {
        if pt_ttbr0 == 0 || ibs.is_empty() {
            return Err("empty ttbr0 or ibs".to_string());
        }
        let t_start = Instant::now();
        let ib0 = ibs[0].0;
        let tsz = if SmmuSharedState::walk_table(pt_ttbr0, 25, ib0, &|p| read_guest_u64(mem, p))
            .is_some()
        {
            25u32
        } else if SmmuSharedState::walk_table(pt_ttbr0, 16, ib0, &|p| read_guest_u64(mem, p))
            .is_some()
        {
            16u32
        } else {
            return Err(format!("ib0={ib0:#x} unmapped in ttbr0={pt_ttbr0:#x}"));
        };

        SmmuSharedState::enumerate_table_spans_zero_copy_into(
            pt_ttbr0,
            tsz,
            &|pa, f| {
                if let Ok(vslice) = mem.get_slice_at_addr(GuestAddress(pa), 4096) {
                    let page = unsafe { &*(vslice.as_ptr() as *const [u8; 4096]) };
                    f(page);
                }
            },
            &mut sync_st.spans_buf,
        );
        if sync_st.spans_buf.is_empty() {
            return Err(format!("0 pages in ttbr0={pt_ttbr0:#x} (tsz={tsz})"));
        }

        let min_va = sync_st.spans_buf.first().map(|p| p.0).unwrap_or(0);
        let max_va = sync_st.spans_buf.last().map(|p| p.0 + p.2).unwrap_or(0);

        let mut ib_head = [0u32; 4];
        if let Some(ib_pa) =
            SmmuSharedState::walk_table(pt_ttbr0, tsz, ib0, &|p| read_guest_u64(mem, p))
        {
            let mut raw = [0u8; 16];
            if mem.read_exact_at_addr(&mut raw, GuestAddress(ib_pa)).is_ok() {
                for j in 0..4 {
                    ib_head[j] = u32::from_le_bytes(raw[j * 4..(j + 1) * 4].try_into().unwrap());
                }
            }
        }

        if host_mirror.is_none() {
            let ram_regions: Vec<(u64, u64, u64)> = mem
                .regions()
                .map(|r| (r.guest_addr.0, r.host_addr as u64, r.size as u64))
                .collect();
            let m = match HostKgslContextMirror::new_zero_copy_vbo(ram_regions) {
                Ok(vbo_mirror) => vbo_mirror,
                Err(vbo_err) => {
                    base::warn!(
                        "[silicavm-gpu] zero-copy VBO unavailable ({vbo_err}); falling back to shadow arena"
                    );
                    HostKgslContextMirror::new()
                        .map_err(|e| format!("HostKgslContextMirror::new failed: {e}"))?
                }
            };
            base::info!(
                "[silicavm-gpu] created shared 1:1 Adreno830 host mirror (mode={}, arena={:#x}..{:#x}, vbos={} ({} GiB), flags={:#x}, coherent={}, first ttbr0={:#x} tsz={} spans={})",
                if m.is_zero_copy_vbo() { "zero-copy-vbo" } else { "shadow-arena" },
                m.non_svm_base(),
                m.non_svm_end(),
                m.vbo_count(),
                m.vbo_total_bytes() / (1024 * 1024 * 1024),
                m.arena_flags(),
                m.arena_coherent(),
                pt_ttbr0,
                tsz,
                sync_st.spans_buf.len(),
            );
            *host_mirror = Some(m);
        }
        let mirror = host_mirror.as_mut().unwrap();
        let spans = &sync_st.spans_buf;

        let non_svm_base = mirror.non_svm_base();
        let non_svm_end = mirror.non_svm_end();
        let vbo_mode = mirror.is_zero_copy_vbo();

        let same_ttbr0 = sync_st.last_ttbr0 == pt_ttbr0;
        if !same_ttbr0 {
            sync_st.last_ttbr0 = pt_ttbr0;
            sync_st.page_hashes.clear();
        }

        let mut synced_in = 0usize;
        let mut missed = 0usize;
        let mut min_miss_va = u64::MAX;
        let mut max_miss_va = 0u64;
        sync_st.wr_pages.clear();

        if vbo_mode {
            // Hard safety barrier: never execute an IB when any guest non-SVM span (`>= non_svm_base`)
            // exceeds the host sparse VBO window. Addresses above `non_svm_end` belong to host
            // `import_useraddr` guest-RAM backing chunks; letting the physical GPU dereference them
            // would DMA-corrupt guest kernel DRAM.
            if let Some((bad_va, bad_sz)) = mirror.find_uncovered_non_svm_span(spans) {
                return Err(format!(
                    "guest non-SVM span {bad_va:#x}..{:#x} outside host VBO ({non_svm_base:#x}..{non_svm_end:#x}, vbos={}); refusing submission to prevent DMA corruption",
                    bad_va.saturating_add(bad_sz),
                    mirror.vbo_count(),
                ));
            }

            // Zero-Copy Direct-DMA VBO path: bind changed guest SMMU VA->PA ranges directly
            // into the host sparse VBO(s) backed by Gunyah-shared guest DRAM (0 CPU copies, 0 hashing).
            let (rebound, vbo_missed) = mirror
                .sync_vbo_spans(pt_ttbr0, spans)
                .map_err(|e| format!("sync_vbo_spans failed: {e}"))?;
            synced_in = rebound;
            missed += vbo_missed;

            // Handle genuine SVM allocations strictly below `non_svm_base` (`< 0x40_0000_0000`),
            // pruning stale host KGSL shmem objects first so `KgslShmemUsage` remains bounded.
            let active_svm_spans: Vec<(u64, u64)> = spans
                .iter()
                .filter(|&&(va, _, _, _)| va < non_svm_base)
                .map(|&(va, _, sz, _)| (va, sz))
                .collect();
            let (evicted_cnt, evicted_bytes) = mirror.begin_svm_submission(&active_svm_spans);
            if evicted_cnt > 0 {
                base::info!(
                    "[silicavm-gpu] evicted {} stale SVM objs ({} MiB freed, live={} objs / {} MiB, ctxs={})",
                    evicted_cnt,
                    evicted_bytes / (1024 * 1024),
                    mirror.svm_region_count(),
                    mirror.svm_total_bytes() / (1024 * 1024),
                    mirror.guest_ctx_count(),
                );
            }
            for &(va, pa, sz, wr) in spans {
                if va >= non_svm_base {
                    continue;
                }
                mirror.ensure_svm_range(va, sz as usize);
                let len = sz as usize;
                let Some(dst_span) = mirror.slice_mut(va, len) else {
                    missed += len / 4096;
                    min_miss_va = min_miss_va.min(va);
                    max_miss_va = max_miss_va.max(va + sz);
                    continue;
                };
                let Ok(vslice) = mem.get_slice_at_addr(GuestAddress(pa), len) else {
                    continue;
                };
                let src_span = unsafe { std::slice::from_raw_parts(vslice.as_ptr(), len) };
                dst_span.copy_from_slice(src_span);
                if wr {
                    let mut off = 0usize;
                    while off + 4096 <= len {
                        let s_pg = &src_span[off..off + 4096];
                        sync_st
                            .wr_pages
                            .push((va + off as u64, pa + off as u64, hash_page_256_fast(s_pg)));
                        off += 4096;
                    }
                }
            }
        } else {
            // Legacy shadow-arena fallback (copies changed pages into host shadow GPU object).
            for &(va, _pa, sz, _wr) in spans {
                if va < non_svm_base || va >= 0x50_0000_0000 {
                    mirror.ensure_svm_range(va, sz as usize);
                }
            }

            for &(va, pa, sz, wr) in spans {
                let len = sz as usize;
                let Some(dst_span) = mirror.slice_mut(va, len) else {
                    missed += len / 4096;
                    min_miss_va = min_miss_va.min(va);
                    max_miss_va = max_miss_va.max(va + sz);
                    continue;
                };
                let Ok(vslice) = mem.get_slice_at_addr(GuestAddress(pa), len) else {
                    continue;
                };
                // SAFETY: `vslice` is valid for `len` bytes backed by live crosvm guest RAM mmap.
                let src_span = unsafe { std::slice::from_raw_parts(vslice.as_ptr(), len) };

                if !wr {
                    if !same_ttbr0 {
                        dst_span.copy_from_slice(src_span);
                        synced_in += len / 4096;
                    } else {
                        let mut off = 0usize;
                        while off + 4096 <= len {
                            let s_pg = &src_span[off..off + 4096];
                            let d_pg = &mut dst_span[off..off + 4096];
                            if s_pg != d_pg {
                                d_pg.copy_from_slice(s_pg);
                                synced_in += 1;
                            }
                            off += 4096;
                        }
                    }
                    continue;
                }

                let mut off = 0usize;
                while off + 4096 <= len {
                    let cur_va = va + off as u64;
                    let cur_pa = pa + off as u64;
                    let s_pg = &src_span[off..off + 4096];
                    let h = hash_page_256_fast(s_pg);
                    if !same_ttbr0 || sync_st.page_hashes.get(&cur_va) != Some(&h) {
                        dst_span[off..off + 4096].copy_from_slice(s_pg);
                        sync_st.page_hashes.insert(cur_va, h);
                        synced_in += 1;
                    }
                    sync_st.wr_pages.push((cur_va, cur_pa, h));
                    off += 4096;
                }
            }
        }
        let in_us = t_start.elapsed().as_micros();

        let t_gpu = Instant::now();
        let host_ibs: Vec<(u64, u64)> = ibs.iter().map(|&(a, sz)| (a, u64::from(sz))).collect();
        let host_ts = mirror
            .execute_ibs_for_ctx((pt_ttbr0, ctxt_id), ctx_flags, &host_ibs, min_va, max_va, 2500)
            .map_err(|e| {
                format!(
                    "host GPU execute_ibs failed (ttbr0={pt_ttbr0:#x} ctxt={ctxt_id} flags={ctx_flags:#x} ib0={ib0:#x} miss={missed} miss_va={min_miss_va:#x}..{max_miss_va:#x}): {e}"
                )
            })?;
        let gpu_us = t_gpu.elapsed().as_micros();

        // Writeback is a complete no-op (`0 us`) in Zero-Copy VBO mode (only runs for legacy
        // shadow arena or rare SVM spans).
        let t_out = Instant::now();
        let mut synced_out = 0usize;
        for &(va, pa, pre_h) in &sync_st.wr_pages {
            if let Some(src) = mirror.slice(va, 4096) {
                let post_h = hash_page_256_fast(src);
                if post_h != pre_h {
                    if let Ok(vslice) = mem.get_slice_at_addr(GuestAddress(pa), 4096) {
                        // SAFETY: `vslice` is valid for 4096 bytes of guest RAM.
                        let dst = unsafe { std::slice::from_raw_parts_mut(vslice.as_mut_ptr(), 4096) };
                        dst.copy_from_slice(src);
                        synced_out += 1;
                    }
                    sync_st.page_hashes.insert(va, post_h);
                }
            }
        }
        let out_us = t_out.elapsed().as_micros();
        sync_st.submit_count += 1;

        let stats = (
            mirror.svm_region_count(),
            mirror.svm_total_bytes() / (1024 * 1024),
            mirror.bound_vbo_entries(),
            (mirror.bound_vbo_bytes() / (1024 * 1024)) as usize,
            mirror.imported_ram_chunks(),
            mirror.guest_ctx_count(),
        );
        Ok((
            host_ts,
            synced_in,
            synced_out,
            missed,
            min_va,
            max_va,
            ib_head,
            in_us,
            gpu_us,
            out_us,
            stats,
        ))
    }

    fn sync_gpu_worker(&self) {
        let pair = Arc::new((std::sync::Mutex::new(false), Condvar::new()));
        if self.gpu_tx.send(GpuWorkerMsg::SyncBarrier(pair.clone())).is_ok() {
            let (lock, cvar) = &*pair;
            if let Ok(mut done) = lock.lock() {
                while !*done {
                    match cvar.wait_timeout(done, std::time::Duration::from_secs(3)) {
                        Ok((g, res)) => {
                            done = g;
                            if res.timed_out() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    }

    fn handle_hfi_doorbell(&mut self) -> bool {
        let (has_doorbell, qtbl) = {
            let Ok(mut guard) = self.inner.lock() else {
                return false;
            };
            (guard.take_hfi_doorbell(), u64::from(guard.hfi_qtbl_gmuaddr()))
        };
        if !has_doorbell {
            return false;
        }
        let Ok(st) = self.smmu.lock() else {
            return false;
        };
        let Some((cb_idx, _)) =
            st.translate_iova(None, qtbl, |pa| read_guest_u64(&self.mem, pa))
        else {
            if self.trace_budget > 0 {
                self.trace_budget -= 1;
                base::warn!(
                    "[silicavm-gmu] HFI doorbell with unmapped qtbl gmuaddr={:#x}",
                    qtbl
                );
            }
            return false;
        };
        let ctx = st.contexts[cb_idx].clone();
        drop(st);

        let (traces, pending_cmds, hfi_irq_now) = {
            let Ok(mut guard) = self.inner.lock() else {
                return false;
            };
            let mem_r = &self.mem;
            let mem_w = &self.mem;
            let traces = guard.process_hfi_cmdq(
                |iova| {
                    let pa = SmmuSharedState::walk_ttbr0(ctx.ttbr0, ctx.tcr, iova, &|p| {
                        read_guest_u64(mem_r, p)
                    })?;
                    let mut b = [0u8; 4];
                    mem_r.read_exact_at_addr(&mut b, GuestAddress(pa)).ok()?;
                    Some(u32::from_le_bytes(b))
                },
                |iova, val| {
                    let Some(pa) = SmmuSharedState::walk_ttbr0(ctx.ttbr0, ctx.tcr, iova, &|p| {
                        read_guest_u64(mem_w, p)
                    }) else {
                        return false;
                    };
                    mem_w
                        .write_all_at_addr(&val.to_le_bytes(), GuestAddress(pa))
                        .is_ok()
                },
            );
            let pending_cmds = guard.drain_context_queues(
                |iova| {
                    let pa = SmmuSharedState::walk_ttbr0(ctx.ttbr0, ctx.tcr, iova, &|p| {
                        read_guest_u64(mem_r, p)
                    })?;
                    let mut b = [0u8; 4];
                    mem_r.read_exact_at_addr(&mut b, GuestAddress(pa)).ok()?;
                    Some(u32::from_le_bytes(b))
                },
                |iova, val| {
                    let Some(pa) = SmmuSharedState::walk_ttbr0(ctx.ttbr0, ctx.tcr, iova, &|p| {
                        read_guest_u64(mem_w, p)
                    }) else {
                        return false;
                    };
                    mem_w
                        .write_all_at_addr(&val.to_le_bytes(), GuestAddress(pa))
                        .is_ok()
                },
            );
            (traces, pending_cmds, guard.hfi_irq_pending())
        };

        for t in &traces {
            if self.trace_budget > 0 {
                self.trace_budget -= 1;
                base::info!(
                    "[silicavm-gmu] HFI CMD id={} dw={} type={} seq={} hdr={:#010x} d1={:#x} d2={:#x} -> ACK (irq={})",
                    t.msg_id,
                    t.size_dwords,
                    t.msg_type,
                    t.seqnum,
                    t.raw_hdr,
                    t.d1,
                    t.d2,
                    hfi_irq_now
                );
            }
        }
        if !traces.is_empty() && hfi_irq_now {
            if let Some(ref evt) = self.gmu_hfi_evt {
                let _ = evt.trigger();
            }
        }

        let had_cmds = !pending_cmds.is_empty();
        for cmd in pending_cmds {
            let _ = self.gpu_tx.send(GpuWorkerMsg::ExecCmd {
                cmd,
                gmu_ttbr0: ctx.ttbr0,
                gmu_tcr: ctx.tcr,
            });
        }

        !traces.is_empty() || had_cmds
    }
}

impl BusDevice for AdrenoGpuAdapter {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::MbiFrame.into()
    }

    fn debug_label(&self) -> String {
        self.inner
            .lock()
            .map(|g| g.debug_label().to_owned())
            .unwrap_or_else(|_| "adreno-830-kgsl-proxy".to_string())
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let val = self
            .inner
            .lock()
            .map(|mut g| g.read(info.offset, width_from_len(data.len())))
            .unwrap_or(0);
        write_le_value(val, data);
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        let val = read_le_value(data);
        // Before halting/resetting the GMU (`REG_GMU_CM3_SYSRESET = 0x1f800 * 4`), drain any in-flight async GPU jobs.
        if (info.offset & !3) == 0x1f800 * 4 && val != 0 {
            self.sync_gpu_worker();
        }
        let (prev_hfi_irq, cur_hfi_irq, cur_kgsl_irq) = match self.inner.lock() {
            Ok(mut g) => {
                let prev = g.hfi_irq_pending();
                g.write(info.offset, width_from_len(data.len()), val);
                (prev, g.hfi_irq_pending(), g.irq_pending())
            }
            Err(_) => (false, false, false),
        };
        let had_doorbell = self.handle_hfi_doorbell();
        if !had_doorbell && cur_hfi_irq && (!prev_hfi_irq || info.offset == 0x1f991 * 4) {
            if let Some(ref evt) = self.gmu_hfi_evt {
                let _ = evt.trigger();
            }
        }
        if cur_kgsl_irq {
            if let Some(ref evt) = self.kgsl_evt {
                let _ = evt.trigger();
            }
        }
    }
}

impl Suspendable for AdrenoGpuAdapter {
    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(())
    }
    fn restore(&mut self, _data: AnySnapshot) -> anyhow::Result<()> {
        Ok(())
    }
    fn sleep(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn wake(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// BusDevice adapter for Qualcomm SM8750 QUPv3 GENI I2C0 (`0xa80000`) supporting
/// both FIFO and SE-DMA transfers against `GuestMemory` and edge SPI completion IRQs.
struct GeniI2cAdapter {
    inner: Sm8750GeniI2c,
    mem: GuestMemory,
    irq_evt: IrqEdgeEvent,
    host_audio: Option<HostAudioBridge>,
    haptic_log_budget: u32,
}

impl GeniI2cAdapter {
    fn new(
        inner: Sm8750GeniI2c,
        mem: GuestMemory,
        irq_evt: IrqEdgeEvent,
        host_audio: Option<HostAudioBridge>,
    ) -> Self {
        Self {
            inner,
            mem,
            irq_evt,
            host_audio,
            haptic_log_budget: 12,
        }
    }
}

impl BusDevice for GeniI2cAdapter {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::MbiFrame.into()
    }

    fn debug_label(&self) -> String {
        self.inner.debug_label().to_owned()
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let val = self.inner.read(info.offset, width_from_len(data.len()));
        write_le_value(val, data);
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        let val = read_le_value(data);
        self.inner
            .write(info.offset, width_from_len(data.len()), val);
        if let Some(op) = self.inner.take_pending_dma() {
            match op {
                GeniDmaOp::Tx {
                    slave_addr,
                    gpa,
                    len,
                } => {
                    let mut buf = vec![0u8; len.min(65536)];
                    let _ = self.mem.read_exact_at_addr(&mut buf, GuestAddress(gpa));
                    self.inner.complete_dma_tx(slave_addr, &buf);
                }
                GeniDmaOp::Rx {
                    slave_addr,
                    gpa,
                    len,
                } => {
                    if let Some(rx) = self.inner.complete_dma_rx(slave_addr, len.min(65536)) {
                        let _ = self.mem.write_all_at_addr(&rx, GuestAddress(gpa));
                    }
                }
            }
        }
        if self.inner.take_irq_pulse() {
            let _ = self.irq_evt.trigger();
        }
        if let Some(ref audio) = self.host_audio {
            for pulse in self.inner.take_haptic_pulses() {
                if self.haptic_log_budget > 0 {
                    self.haptic_log_budget -= 1;
                    base::info!(
                        "[silicavm-haptics] cs40l25a -> host CS40L26A ({}ms amp={:.2} freq={:.0}Hz)",
                        pulse.duration_ms,
                        pulse.amplitude,
                        pulse.freq_hz
                    );
                }
                audio.trigger_haptic(pulse);
            }
        }
    }
}

impl Suspendable for GeniI2cAdapter {
    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(())
    }
    fn restore(&mut self, _data: AnySnapshot) -> anyhow::Result<()> {
        Ok(())
    }
    fn sleep(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn wake(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Simple word-addressed read/write MMIO backing for auxiliary SoC register windows
/// (such as SM8750 UFS `ice`, `mcq_vs`, and `mcq_sqd`).
struct ScratchMmioDevice {
    label: &'static str,
    regs: Vec<u32>,
}

impl ScratchMmioDevice {
    fn new(label: &'static str, size_bytes: u64) -> Self {
        Self {
            label,
            regs: vec![0u32; (size_bytes / 4) as usize],
        }
    }
}

impl BusDevice for ScratchMmioDevice {
    fn device_id(&self) -> DeviceId {
        CrosvmDeviceId::MbiFrame.into()
    }

    fn debug_label(&self) -> String {
        self.label.to_owned()
    }

    fn read(&mut self, info: BusAccessInfo, data: &mut [u8]) {
        let idx = (info.offset / 4) as usize;
        let val = u64::from(self.regs.get(idx).copied().unwrap_or(0));
        write_le_value(val, data);
    }

    fn write(&mut self, info: BusAccessInfo, data: &[u8]) {
        let idx = (info.offset / 4) as usize;
        if let Some(slot) = self.regs.get_mut(idx) {
            *slot = read_le_value(data) as u32;
        }
    }
}

impl Suspendable for ScratchMmioDevice {
    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(())
    }

    fn restore(&mut self, _data: AnySnapshot) -> anyhow::Result<()> {
        Ok(())
    }

    fn sleep(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    fn wake(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Active SilicaVM platform ID from `SILICAVM_PLATFORM`, if enabled.
pub fn active_platform() -> Option<String> {
    std::env::var("SILICAVM_PLATFORM")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Minimum GICv3 SPI index allocated to SilicaVM native platform devices.
/// Starting at 32 skips `crosvm`'s built-in low SPIs (`0..31`) while staying
/// well below SPI 58 (`hwirq-90`), where Gunyah RM assigns its edge-triggered
/// `rm-rpc` / `gh_msgq` interrupts.
const MIN_SILICAVM_SPI: u32 = 32;

fn allocate_edge_spi(
    irq_chip: &mut dyn IrqChip,
    system_allocator: &mut SystemAllocator,
    label: &str,
) -> Result<(u32, IrqEdgeEvent), String> {
    let mut spi = system_allocator
        .allocate_irq()
        .ok_or_else(|| format!("silicavm: failed to allocate GICv3 SPI for {label}"))?;
    while spi < MIN_SILICAVM_SPI {
        spi = system_allocator
            .allocate_irq()
            .ok_or_else(|| format!("silicavm: failed to allocate high GICv3 SPI for {label}"))?;
    }
    let evt = IrqEdgeEvent::new()
        .map_err(|e| format!("silicavm: failed to create IrqEdgeEvent for {label}: {e}"))?;
    let source = IrqEventSource {
        device_id: CrosvmDeviceId::MbiFrame.into(),
        queue_id: 0,
        device_name: label.to_string(),
    };
    irq_chip
        .register_edge_irq_event(spi, &evt, source)
        .map_err(|e| format!("silicavm: failed to register edge SPI {spi} for {label}: {e}"))?;
    Ok((spi, evt))
}

const MIN_SILICAVM_LEVEL_SPI: u32 = 80;

fn allocate_level_spi(
    irq_chip: &mut dyn IrqChip,
    system_allocator: &mut SystemAllocator,
    label: &str,
) -> Result<(u32, IrqLevelEvent), String> {
    let mut spi = system_allocator
        .allocate_irq()
        .ok_or_else(|| format!("silicavm: failed to allocate GICv3 SPI for {label}"))?;
    while spi < MIN_SILICAVM_LEVEL_SPI {
        spi = system_allocator
            .allocate_irq()
            .ok_or_else(|| format!("silicavm: failed to allocate high GICv3 SPI for {label}"))?;
    }
    let evt = IrqLevelEvent::new()
        .map_err(|e| format!("silicavm: failed to create IrqLevelEvent for {label}: {e}"))?;
    let source = IrqEventSource {
        device_id: CrosvmDeviceId::MbiFrame.into(),
        queue_id: 0,
        device_name: label.to_string(),
    };
    irq_chip
        .register_level_irq_event(spi, &evt, source)
        .map_err(|e| format!("silicavm: failed to register level SPI {spi} for {label}: {e}"))?;
    Ok((spi, evt))
}

/// Register native SoC MMIO devices onto `crosvm`'s `mmio_bus` when
/// `SILICAVM_PLATFORM` is set (zero `virtio` devices exposed to the guest).
pub fn register_platform_devices(
    mmio_bus: &Bus,
    mem: &GuestMemory,
    irq_chip: &mut dyn IrqChip,
    system_allocator: &mut SystemAllocator,
) -> Result<(), String> {
    let Some(platform) = active_platform() else {
        return Ok(());
    };

    match platform.as_str() {
        "qcom-sm8750" => {
            let shared_ipcc: Arc<std::sync::Mutex<Option<Arc<Mutex<IpccGlinkAdapter>>>>> =
                Arc::new(std::sync::Mutex::new(None));

            let (uart_spi, uart_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-geni-uart")?;
            ALLOCATED_UART_SPI.store(uart_spi, Ordering::SeqCst);

            let uart = GeniUartAdapter::new(
                SM8750_GENI_UART_BASE,
                mem.clone(),
                Some(uart_evt),
                Arc::clone(&shared_ipcc),
            );
            let uart_range = uart.inner.mmio_range();
            mmio_bus
                .insert(Arc::new(Mutex::new(uart)), uart_range.base, uart_range.size)
                .map_err(|e| format!("failed to insert sm8750-geni-uart: {e}"))?;

            let rpmh = Sm8750RpmhStub::new(SM8750_RPMH_APPS_RSC_BASE, SM8750_RPMH_APPS_RSC_SIZE);
            let rpmh_range = rpmh.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(rpmh))),
                    rpmh_range.base,
                    rpmh_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-rpmh-rsc: {e}"))?;

            let tsens0 = Sm8750ThermalStub::new(SM8750_TSENS0_BASE, 15);
            let tsens0_range = tsens0.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(tsens0))),
                    tsens0_range.base,
                    tsens0_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-tsens0: {e}"))?;

            let tsens1 = Sm8750ThermalStub::new(SM8750_TSENS1_BASE, 7);
            let tsens1_range = tsens1.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(tsens1))),
                    tsens1_range.base,
                    tsens1_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-tsens1: {e}"))?;

            let ufs_phy = Sm8750UfsPhyStub::new(SM8750_UFS_PHY_MMIO_BASE);
            let ufs_phy_range = ufs_phy.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(ufs_phy))),
                    ufs_phy_range.base,
                    ufs_phy_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-ufs-phy: {e}"))?;

            let (ufs_spi, ufs_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-ufs-ice")?;
            ALLOCATED_UFS_SPI.store(ufs_spi, Ordering::SeqCst);

            let ident = SyntheticIdentity::from_env();
            let mut ufs = Sm8750UfsIceStub::new(SM8750_UFSHC_BASE);
            ufs.set_serial(ident.ufs_serial_hex.clone());
            if let Ok(lun0_path) = std::env::var("SILICAVM_UFS_LUN0") {
                let p = lun0_path.trim();
                if !p.is_empty() {
                    let overlay_path = std::env::var("SILICAVM_UFS_LUN0_OVERLAY")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let lun0 = if let Some(ref ovl) = overlay_path {
                        let lun = UfsLun::open_overlay(0, Path::new(p), Path::new(ovl)).map_err(
                            |e| {
                                format!(
                                    "failed to open UFS LUN0 overlay '{ovl}' over base '{p}': {e}"
                                )
                            },
                        )?;
                        base::info!(
                            "SilicaVM: attached UFS 4.0 LUN 0 CoW overlay '{}' over read-only base '{}' ({} blocks x 4096 B)",
                            ovl,
                            p,
                            lun.num_blocks()
                        );
                        lun
                    } else {
                        let ro = std::env::var("SILICAVM_UFS_LUN0_RO")
                            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                            .unwrap_or(false);
                        let lun = UfsLun::open_file(0, Path::new(p), ro)
                            .map_err(|e| format!("failed to open SILICAVM_UFS_LUN0 '{p}': {e}"))?;
                        base::info!(
                            "SilicaVM: attached UFS 4.0 LUN 0 '{}' ({} blocks x 4096 B, ro={})",
                            p,
                            lun.num_blocks(),
                            ro
                        );
                        lun
                    };
                    ufs.attach_lun(lun0);
                }
            }
            let ufs_range = ufs.mmio_range();
            let ufs_adapter = UfsDeviceAdapter::new(ufs, mem.clone(), Some(ufs_evt));
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(ufs_adapter)),
                    ufs_range.base,
                    ufs_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-ufs-ice: {e}"))?;

            let ice = Sm8750IceEngine::new(SM8750_UFS_AUX_BASE, SM8750_UFS_AUX_SIZE);
            let ice_range = ice.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(ice))),
                    ice_range.base,
                    ice_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-ufs-ice-engine: {e}"))?;

            let tcsr = Sm8750TcsrMutex::new(SM8750_TCSR_MUTEX_BASE);
            let tcsr_range = tcsr.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(tcsr))),
                    tcsr_range.base,
                    tcsr_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-tcsr-mutex: {e}"))?;

            mmio_bus
                .insert(
                    Arc::new(Mutex::new(ScratchMmioDevice::new(
                        "sm8750-msm-imem",
                        SM8750_MSM_IMEM_SIZE,
                    ))),
                    SM8750_MSM_IMEM_BASE,
                    SM8750_MSM_IMEM_SIZE,
                )
                .map_err(|e| format!("failed to insert sm8750-msm-imem: {e}"))?;

            // Populate authentic SMEM v12 table (`soc_id=618`, `SM8750`) in reserved guest RAM
            let smem_img = build_sm8750_smem_image(ident.smem_serial_num());
            match mem.write_all_at_addr(&smem_img, GuestAddress(SM8750_SMEM_GUEST_ADDR)) {
                Ok(()) => base::info!(
                    "SilicaVM: populated SMEM v12 table at guest PA {:#x} ({} KiB, soc_id=618 SM8750)",
                    SM8750_SMEM_GUEST_ADDR,
                    smem_img.len() / 1024
                ),
                Err(e) => base::warn!(
                    "SilicaVM: could not write SMEM v12 at {:#x}: {} (guest RAM may be < 256 MiB)",
                    SM8750_SMEM_GUEST_ADDR,
                    e
                ),
            }

            // Populate Qualcomm Command DB (`qcom,cmd-db`) for RPMh ARC/BCM tables
            let cmd_db_img = build_sm8750_cmd_db_image();
            match mem.write_all_at_addr(&cmd_db_img, GuestAddress(SM8750_CMD_DB_GUEST_ADDR)) {
                Ok(()) => base::info!(
                    "SilicaVM: populated cmd-db v1 at guest PA {:#x} ({} KiB)",
                    SM8750_CMD_DB_GUEST_ADDR,
                    cmd_db_img.len() / 1024
                ),
                Err(e) => base::warn!(
                    "SilicaVM: could not write cmd-db at {:#x}: {}",
                    SM8750_CMD_DB_GUEST_ADDR,
                    e
                ),
            }

            // Register SM8750 LLCC v6 bank/broadcast MMIO windows (`qcom,sun-llcc`)
            for (i, &llcc_base) in SM8750_LLCC_BASES.iter().enumerate() {
                let llcc = Sm8750Llcc::new(llcc_base, SM8750_LLCC_WINDOW_SIZE);
                let r = llcc.mmio_range();
                mmio_bus
                    .insert(Arc::new(Mutex::new(MmioDeviceAdapter::new(llcc))), r.base, r.size)
                    .map_err(|e| format!("failed to insert sm8750-llcc[{i}]: {e}"))?;
            }

            // Register SM8750 KGSL QSMMU-v500 (`kgsl-smmu@3da0000`)
            let (smmu_spi, _smmu_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-kgsl-smmu-global")?;
            ALLOCATED_SMMU_SPI.store(smmu_spi, Ordering::SeqCst);
            let (smmu_ctx_spi, _smmu_ctx_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-kgsl-smmu-ctx")?;
            ALLOCATED_SMMU_CTX_SPI.store(smmu_ctx_spi, Ordering::SeqCst);
            let kgsl_smmu =
                Sm8750SmmuV500::new("kgsl-smmu", SM8750_KGSL_SMMU_BASE, SM8750_KGSL_SMMU_SIZE);
            let kgsl_smmu_state = kgsl_smmu.shared_state();
            let smmu_range = kgsl_smmu.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(kgsl_smmu))),
                    smmu_range.base,
                    smmu_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-kgsl-smmu: {e}"))?;

            // Register SM8750 APPS QSMMU-v500 (`apps-smmu@15000000`) for MDSS SDE display
            let (apps_smmu_spi, _apps_smmu_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-apps-smmu-global")?;
            ALLOCATED_APPS_SMMU_SPI.store(apps_smmu_spi, Ordering::SeqCst);
            let (apps_smmu_ctx_spi, _apps_smmu_ctx_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-apps-smmu-ctx")?;
            ALLOCATED_APPS_SMMU_CTX_SPI.store(apps_smmu_ctx_spi, Ordering::SeqCst);
            let apps_smmu =
                Sm8750SmmuV500::new("apps-smmu", SM8750_APPS_SMMU_BASE, SM8750_APPS_SMMU_SIZE);
            let apps_smmu_state = apps_smmu.shared_state();
            let apps_smmu_range = apps_smmu.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(apps_smmu))),
                    apps_smmu_range.base,
                    apps_smmu_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-apps-smmu: {e}"))?;

            // Register SM8750 MDSS DPU v12.0 + DSI v2.9 + 3nm PHY/PLL (`qcom,mdss_mdp@ae00000`)
            let (mdss_spi, mdss_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-mdss-sde")?;
            ALLOCATED_MDSS_SPI.store(mdss_spi, Ordering::SeqCst);
            let mdss = Sm8750MdssSde::new(SM8750_MDSS_BASE, SM8750_MDSS_SIZE);
            let mdss_range = mdss.mmio_range();
            let mdss_adapter =
                MdssDisplayAdapter::new(mdss, mem.clone(), Arc::clone(&apps_smmu_state), Some(mdss_evt));
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(mdss_adapter)),
                    mdss_range.base,
                    mdss_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-mdss-sde: {e}"))?;

            // Register SM8750 TLMM pinctrl/GPIO controller (`qcom,sun-tlmm` @ 0x0f000000)
            // with shared register state so host touchscreen events raise TLMM GPIO 13 IRQ
            // and physical host Power/Vol+/Vol- buttons drive active-low GPIOs 100/101/102.
            let (tlmm_spi, tlmm_evt_raw) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-sun-tlmm")?;
            ALLOCATED_TLMM_SPI.store(tlmm_spi, Ordering::SeqCst);
            let tlmm_evt = Arc::new(tlmm_evt_raw);
            // SM8750 (`qcom,sun-tlmm` @ 0x0f00_0000) places GPIO 0 at REG_BASE = 0x0010_0000:
            //   tile_base = 0x0010_0000 + pin * 0x1000
            //   +0x04 = io_reg (bit 0 = input level), +0x0c = intr_status_reg (bit 0 = IRQ status).
            const TLMM_SUN_REG_BASE: usize = 0x0010_0000;
            const TLMM_GPIO13_INTR_STATUS_IDX: usize = (TLMM_SUN_REG_BASE + 13 * 0x1000 + 0x0c) / 4;
            let mut tlmm_scratch = ScratchMmioDevice::new("sm8750-sun-tlmm", SM8750_SUN_TLMM_SIZE);
            // Active-low gpio-keys (Power=100, Vol+=101, Vol-=102): idle/released = logic high (1).
            for pin in [100usize, 101, 102] {
                let io_idx = (TLMM_SUN_REG_BASE + pin * 0x1000 + 0x04) / 4;
                if let Some(slot) = tlmm_scratch.regs.get_mut(io_idx) {
                    *slot = 1;
                }
            }
            let tlmm_dev = Arc::new(Mutex::new(tlmm_scratch));
            mmio_bus
                .insert(
                    Arc::clone(&tlmm_dev) as Arc<Mutex<dyn BusDevice>>,
                    SM8750_SUN_TLMM_BASE,
                    SM8750_SUN_TLMM_SIZE,
                )
                .map_err(|e| format!("failed to insert sm8750-sun-tlmm: {e}"))?;

            // Attach non-grabbing physical host Power / Vol+ / Vol- bridge -> `/soc/gpio_keys`
            {
                let tlmm_for_btns = Arc::clone(&tlmm_dev);
                let evt_for_btns = Arc::clone(&tlmm_evt);
                let btn_log_count = Arc::new(AtomicU32::new(0));
                match spawn_host_button_bridge(move |btn, pressed| {
                    let pin = match btn {
                        HostButton::Power => 100usize,
                        HostButton::VolumeUp => 101usize,
                        HostButton::VolumeDown => 102usize,
                    };
                    let io_idx = (TLMM_SUN_REG_BASE + pin * 0x1000 + 0x04) / 4;
                    let intr_idx = (TLMM_SUN_REG_BASE + pin * 0x1000 + 0x0c) / 4;
                    {
                        let mut tlmm = tlmm_for_btns.lock();
                        if let Some(slot) = tlmm.regs.get_mut(io_idx) {
                            // GPIO_ACTIVE_LOW: pressed = 0, released = 1
                            if pressed {
                                *slot &= !1;
                            } else {
                                *slot |= 1;
                            }
                        }
                        if let Some(slot) = tlmm.regs.get_mut(intr_idx) {
                            *slot |= 1;
                        }
                    }
                    let _ = evt_for_btns.trigger();
                    let n = btn_log_count.fetch_add(1, Ordering::Relaxed);
                    if n < 24 {
                        base::info!(
                            "[silicavm-buttons] {:?} {} -> TLMM gpio{}",
                            btn,
                            if pressed { "DOWN" } else { "UP" },
                            pin
                        );
                    }
                }) {
                    Ok(devs) => {
                        let desc: Vec<String> = devs
                            .into_iter()
                            .map(|(p, n)| format!("{p} ({n})"))
                            .collect();
                        base::info!(
                            "SilicaVM: attached host physical button bridge [{}] -> /soc/gpio_keys (TLMM gpios 100/101/102, spi={})",
                            desc.join(", "),
                            tlmm_spi
                        );
                    }
                    Err(e) => base::warn!(
                        "SilicaVM: host physical button bridge unavailable ({}); guest /soc/gpio_keys ready without host events",
                        e
                    ),
                }
            }

            // Register SM8750 QUPv3 wrapper (`0xac0000`) + GENI I2C0 (`0xa80000`) + native
            // `atmel,maxtouch@4a` touchscreen bridged from host `/dev/input/event*` (zero virtio-input).
            let qup = Sm8750QupWrapper::new(SM8750_QUPV3_1_BASE, SM8750_QUPV3_1_SIZE);
            let qup_range = qup.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(qup))),
                    qup_range.base,
                    qup_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-qupv3-1: {e}"))?;

            let (i2c0_spi, i2c0_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-geni-i2c0")?;
            ALLOCATED_I2C0_SPI.store(i2c0_spi, Ordering::SeqCst);

            let touch_model = Arc::new(std::sync::Mutex::new(AtmelMxtTouch::new(1080, 2340)));
            let tlmm_for_touch = Arc::clone(&tlmm_dev);
            let evt_for_touch = Arc::clone(&tlmm_evt);
            match spawn_host_touch_bridge(Arc::clone(&touch_model), move || {
                {
                    let mut tlmm = tlmm_for_touch.lock();
                    if let Some(slot) = tlmm.regs.get_mut(TLMM_GPIO13_INTR_STATUS_IDX) {
                        *slot |= 1;
                    }
                }
                let _ = evt_for_touch.trigger();
            }) {
                Ok((dev_path, dev_name, hx, hy)) => base::info!(
                    "SilicaVM: attached host touchscreen bridge '{}' ({}, raw max {}x{}) -> QUPv3 I2C0 atmel,maxtouch@4a (i2c_spi={}, tlmm_gpio13_spi={})",
                    dev_path,
                    dev_name,
                    hx,
                    hy,
                    i2c0_spi,
                    tlmm_spi
                ),
                Err(e) => base::warn!(
                    "SilicaVM: host touchscreen bridge unavailable ({}); guest atmel,maxtouch@4a ready without host events",
                    e
                ),
            }
            // Arm HAL-free host SM8750 stereo speaker + mic + CS40L26A LRA haptics engine
            // (lazy `dlopen("/vendor/lib64/libagm.so")` + `libaudioroute.so`; zero Android HALs).
            let host_audio = match HostAudioBridge::spawn(|msg| {
                base::info!("[silicavm-audio] {msg}");
            }) {
                Ok(bridge) => {
                    base::info!(
                        "SilicaVM: armed HAL-free host libagm stereo speaker + mic + CS40L26A haptics bridge"
                    );
                    Some(bridge)
                }
                Err(e) => {
                    base::warn!("SilicaVM: host HAL-free audio bridge unavailable ({e})");
                    None
                }
            };

            let geni_i2c =
                Sm8750GeniI2c::new(SM8750_GENI_I2C0_BASE, SM8750_GENI_I2C0_SIZE, touch_model);
            let i2c_range = geni_i2c.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(GeniI2cAdapter::new(
                        geni_i2c,
                        mem.clone(),
                        i2c0_evt,
                        host_audio.clone(),
                    ))),
                    i2c_range.base,
                    i2c_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-geni-i2c0: {e}"))?;

            // Register SM8750 LPASS CDC codec macro MMIO windows (`wsa/rx/tx-macro` @ 0x06AA_0000..0x06C0_0000
            // and `va-macro` @ 0x0766_0000..0x0768_0000) so stock `lpass_cdc_dlkm.ko` + `machine_dlkm.ko`
            // (`qcom,sun-asoc-snd`) expose `CODEC_DMA-LPAIF_WSA-RX-0` and `CODEC_DMA-LPAIF_RXTX-TX-3`.
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(ScratchMmioDevice::new(
                        "sm8750-lpass-cdc",
                        0x0016_0000,
                    ))),
                    0x06aa_0000,
                    0x0016_0000,
                )
                .map_err(|e| format!("failed to insert sm8750-lpass-cdc: {e}"))?;
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(ScratchMmioDevice::new(
                        "sm8750-lpass-va",
                        0x0002_0000,
                    ))),
                    0x0766_0000,
                    0x0002_0000,
                )
                .map_err(|e| format!("failed to insert sm8750-lpass-va: {e}"))?;

            // Register SM8750 ADSP PAS register aperture (`0x0300_0000`, 64 KiB) +
            // Qualcomm IPCC v1 (`0x0040_6000`) + GLINK-SMEM (`IPCRTR`) +
            // QRTR Qualcomm Sensor Hub (`SNS_CLIENT_SVC` = 400) with zero virtio traces.
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(ScratchMmioDevice::new(
                        "sm8750-adsp-pas-regs",
                        0x1_0000,
                    ))),
                    0x0300_0000,
                    0x1_0000,
                )
                .map_err(|e| format!("failed to insert sm8750-adsp-pas-regs: {e}"))?;

            let (ipcc_spi, ipcc_evt) =
                allocate_level_spi(irq_chip, system_allocator, "sm8750-ipcc")?;
            ALLOCATED_IPCC_SPI.store(ipcc_spi, Ordering::SeqCst);
            let ipcc = Sm8750Ipcc::new(SM8750_IPCC_BASE, SM8750_IPCC_SIZE);
            let ipcc_range = ipcc.mmio_range();
            let ipcc_adapter = Arc::new(Mutex::new(IpccGlinkAdapter::new(
                ipcc,
                mem.clone(),
                Arc::clone(&apps_smmu_state),
                ipcc_evt,
            )));
            if let Ok(mut slot) = shared_ipcc.lock() {
                *slot = Some(Arc::clone(&ipcc_adapter));
            }
            {
                let ipcc_for_sensors = Arc::clone(&ipcc_adapter);
                match HostSensorBridge::spawn(
                    move |data_type, sample| {
                        ipcc_for_sensors
                            .lock()
                            .inject_host_sensor_sample(data_type, sample);
                    },
                    |msg| base::info!("[silicavm-sensors] {msg}"),
                ) {
                    Ok(bridge) => {
                        ipcc_adapter.lock().set_host_sensors(bridge);
                        base::info!(
                            "SilicaVM: armed HAL-free host AF_QIPCRTR SSC sensor hub bridge (lazy connect on first guest subscribe)"
                        );
                    }
                    Err(e) => base::warn!(
                        "SilicaVM: host SSC sensor bridge unavailable ({e}); guest sensors remain virtual"
                    ),
                }
            }
            if let Some(audio_bridge) = host_audio {
                let weak = Arc::downgrade(&ipcc_adapter);
                ipcc_adapter.lock().set_host_audio(audio_bridge, weak);
            }
            mmio_bus
                .insert(
                    Arc::clone(&ipcc_adapter) as Arc<Mutex<dyn BusDevice>>,
                    ipcc_range.base,
                    ipcc_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-ipcc: {e}"))?;

            // Block 4A: Optional USB xHCI 1.10 CDC-ECM Ethernet (`usb0`) fallback.
            // Disabled by default so stock guest Android uses native PCIe Wi-Fi (`wlan0`,
            // `TRANSPORT_WIFI`) exclusively with zero IP/MAC/route collision with `usb0`.
            // Set `SILICAVM_ENABLE_USB_NET=1` to re-enable for debugging.
            let container_ident = SyntheticIdentity::from_env();
            let enable_usb_net = matches!(
                std::env::var("SILICAVM_ENABLE_USB_NET").as_deref(),
                Ok("1") | Ok("true") | Ok("yes")
            );
            if enable_usb_net {
                let (xhci_spi, xhci_evt) =
                    allocate_level_spi(irq_chip, system_allocator, "sm8750-xhci-net")?;
                ALLOCATED_XHCI_SPI.store(xhci_spi, Ordering::SeqCst);
                let xhci_dev = Sm8750XhciNet::new(SM8750_XHCI_BASE, container_ident.wifi_mac);
                let xhci_range = xhci_dev.mmio_range();
                let xhci_adapter = Arc::new(Mutex::new(XhciNetAdapter::new(
                    xhci_dev,
                    mem.clone(),
                    xhci_evt,
                )));
                {
                    let xhci_poller = Arc::downgrade(&xhci_adapter);
                    let _ = std::thread::Builder::new()
                        .name("silicavm-nat-poll".to_string())
                        .spawn(move || loop {
                            std::thread::sleep(std::time::Duration::from_millis(8));
                            let Some(dev) = xhci_poller.upgrade() else {
                                break;
                            };
                            let _ = dev.lock().poll_nat_async();
                        });
                }
                mmio_bus
                    .insert(
                        Arc::clone(&xhci_adapter) as Arc<Mutex<dyn BusDevice>>,
                        xhci_range.base,
                        xhci_range.size,
                    )
                    .map_err(|e| format!("failed to insert sm8750-xhci-net: {e}"))?;
            }

            // Block 4B: Zero-VirtIO Bluetooth 5.4 HCI via SM8750 GENI HS-UART (`ttyHS0`)
            // + QCA WCN7850 (`peach`) H4/IBS controller exposing container's `bt_mac`.
            // Stock `msm_geni_serial.ko` requests `IRQF_TRIGGER_HIGH` (4) in `devm_request_threaded_irq`,
            // so register as a Gunyah level irqfd (`GH_IRQFD_LEVEL`) + FDT `IRQ_TYPE_LEVEL_HIGH` (4)
            // to match `GICD_ICFGR` and prevent an EOI IRQ storm on CPU 0.
            let (bt_uart_spi, bt_uart_evt) =
                allocate_level_spi(irq_chip, system_allocator, "sm8750-bt-geni-uart")?;
            ALLOCATED_BT_UART_SPI.store(bt_uart_spi, Ordering::SeqCst);
            let bt_uart_dev = Sm8750BtGeniUart::new(SM8750_BT_UART_BASE, container_ident.bt_mac);
            let bt_uart_range = bt_uart_dev.mmio_range();
            let bt_uart_adapter = Arc::new(Mutex::new(BtGeniUartAdapter::new(
                bt_uart_dev,
                mem.clone(),
                bt_uart_evt,
            )));
            mmio_bus
                .insert(
                    bt_uart_adapter as Arc<Mutex<dyn BusDevice>>,
                    bt_uart_range.base,
                    bt_uart_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-bt-geni-uart: {e}"))?;

            // Native PCIe0 Root Complex (`qcom,pci-msm`) + WCN7851 Endpoint (`17cb:110e`)
            // + 32 contiguous edge MBI MSI GICv3 SPIs for unmodified guest `cnss2.ko` / `qca_cld3_peach_v2.ko`.
            let mut pcie0_msi_evts = Vec::with_capacity(SM8750_PCIE0_MSI_VECTORS);
            let mut first_msi_spi = u32::MAX;
            for (idx, slot) in ALLOCATED_PCIE0_MSI_SPIS.iter().enumerate() {
                let (spi, evt) = allocate_edge_spi(
                    irq_chip,
                    system_allocator,
                    &format!("sm8750-pcie0-msi-{idx}"),
                )?;
                if idx == 0 {
                    first_msi_spi = spi;
                }
                slot.store(spi, Ordering::SeqCst);
                pcie0_msi_evts.push(evt);
            }
            base::info!(
                "[silicavm-wlan] allocated {} GICv3 MBI MSI SPIs starting at SPI {} (INTID {})",
                SM8750_PCIE0_MSI_VECTORS,
                first_msi_spi,
                first_msi_spi + 32
            );
            let pcie0_msi_evts = Arc::new(pcie0_msi_evts);
            let wlan_peach = Arc::new(Mutex::new(Sm8750WlanPeach::new(container_ident.wifi_mac)));
            let wlan_windows: &[(&'static str, WlanMmioRegion, u64, u64, u32)] = &[
                ("pcie0-parf", WlanMmioRegion::Parf, SM8750_PCIE0_PARF_BASE, SM8750_PCIE0_PARF_SIZE, 24),
                ("pcie0-phy", WlanMmioRegion::Phy, SM8750_PCIE0_PHY_BASE, SM8750_PCIE0_PHY_SIZE, 16),
                ("pcie0-crm", WlanMmioRegion::PcieCrm, SM8750_PCIE0_CRM_BASE, SM8750_PCIE0_CRM_SIZE, 16),
                ("pcie0-sm", WlanMmioRegion::PcieSm, SM8750_PCIE0_SM_BASE, SM8750_PCIE0_SM_SIZE, 8),
                ("pcie0-dmcore", WlanMmioRegion::DmCore, SM8750_PCIE0_DMCORE_BASE, SM8750_PCIE0_DMCORE_SIZE, 32),
                ("pcie0-iatu", WlanMmioRegion::Iatu, SM8750_PCIE0_IATU_BASE, SM8750_PCIE0_IATU_SIZE, 24),
                ("pcie0-conf", WlanMmioRegion::Conf, SM8750_PCIE0_CONF_BASE, SM8750_PCIE0_CONF_SIZE, 48),
                ("wcn7851-bar0", WlanMmioRegion::Bar0, SM8750_PCIE0_BAR0_BASE, SM8750_PCIE0_BAR0_SIZE, 128),
            ];
            for &(label, region, base, size, budget) in wlan_windows {
                let adapter = Arc::new(Mutex::new(WlanPeachWindowAdapter::new(
                    label,
                    region,
                    wlan_peach.clone(),
                    mem.clone(),
                    pcie0_msi_evts.clone(),
                    budget,
                )));
                mmio_bus
                    .insert(adapter as Arc<Mutex<dyn BusDevice>>, base, size)
                    .map_err(|e| format!("failed to insert {label}: {e}"))?;
            }

            // Background NAT RX poller for native `wlan0` DP SRNG (`REO2SW[0]` + MSI)
            {
                let wlan_poll = wlan_peach.clone();
                let mem_poll = mem.clone();
                let msi_poll = pcie0_msi_evts.clone();
                let _ = std::thread::Builder::new()
                    .name("silicavm-wlan-rx".to_string())
                    .spawn(move || loop {
                        std::thread::sleep(std::time::Duration::from_millis(4));
                        let (msi_mask, traces) = {
                            let mut dev = wlan_poll.lock();
                            let read_fn = |gpa: u64, buf: &mut [u8]| -> bool {
                                mem_poll
                                    .read_exact_at_addr(buf, vm_memory::GuestAddress(gpa))
                                    .is_ok()
                            };
                            let write_fn = |gpa: u64, buf: &[u8]| -> bool {
                                mem_poll
                                    .write_all_at_addr(buf, vm_memory::GuestAddress(gpa))
                                    .is_ok()
                            };
                            dev.poll_dp_rx(&read_fn, &write_fn);
                            (dev.take_pending_msi_mask(), dev.drain_traces())
                        };
                        for t in traces {
                            base::info!("[silicavm-wlan] {t}");
                        }
                        if msi_mask != 0 {
                            for vec_idx in 0..SM8750_PCIE0_MSI_VECTORS {
                                if (msi_mask & (1u32 << vec_idx)) != 0 {
                                    if let Some(evt) = msi_poll.get(vec_idx) {
                                        let _ = evt.trigger();
                                    }
                                }
                            }
                        }
                    });
            }

            // Install Gunyah in-RAM __arm_smccc_smc -> GENI MMIO mailbox trampoline
            // (keeps 100% of UFS disk / AVB 2.0 / dm-verity / SELinux untouched stock).
            match install_gunyah_smc_bridge(mem) {
                Ok(active) => SMC_BRIDGE_ACTIVE.store(active, Ordering::SeqCst),
                Err(e) => base::warn!("SilicaVM: Gunyah SMC bridge disabled: {e}"),
            }

            // `msm_kgsl.ko`'s `kgsl_request_irq` explicitly requests `IRQF_TRIGGER_HIGH` (4),
            // so register KGSL/GMU-HFI SPIs as Gunyah level irqfds (`GH_IRQFD_LEVEL`) to match
            // the guest GICv3 `GICD_ICFGR` trigger type and prevent an EOI IRQ storm.
            // The unused GMU fault IRQ uses an unregistered high SPI (120) so `gh_dbl.ko` never
            // maps a conflicting edge doorbell on `spi=42` (`hwirq-74`).
            let (kgsl_spi, kgsl_evt) =
                allocate_level_spi(irq_chip, system_allocator, "adreno-830-kgsl")?;
            ALLOCATED_KGSL_SPI.store(kgsl_spi, Ordering::SeqCst);
            let (gmu_hfi_spi, gmu_hfi_evt) =
                allocate_level_spi(irq_chip, system_allocator, "adreno-830-gmu-hfi")?;
            ALLOCATED_GMU_HFI_SPI.store(gmu_hfi_spi, Ordering::SeqCst);
            let gmu_spi = 120u32;
            ALLOCATED_GMU_SPI.store(gmu_spi, Ordering::SeqCst);

            let mut gpu = Adreno830MmioProxy::new(SM8750_KGSL_MMIO_BASE);
            match HostKgslDevice::open() {
                Ok(host_dev) => {
                    let p = host_dev.properties().clone();
                    gpu.attach_host_kgsl(host_dev);
                    base::info!(
                        "SilicaVM: attached physical host /dev/kgsl-3d0 ({}, chip_id={:#x}, {}-bit SMMU, GMEM={} KiB)",
                        p.gpu_model,
                        p.chip_id,
                        p.bitness,
                        p.gmem_size_bytes / 1024
                    );
                }
                Err(e) => {
                    base::warn!(
                        "SilicaVM: host /dev/kgsl-3d0 unavailable ({}); Adreno830 MMIO running in register-only mode",
                        e
                    );
                }
            }
            let gpu_range = gpu.mmio_range();
            let gpu_adapter = AdrenoGpuAdapter::new(
                gpu,
                mem.clone(),
                kgsl_smmu_state,
                Some(kgsl_evt),
                Some(gmu_hfi_evt),
            );
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(gpu_adapter)),
                    gpu_range.base,
                    gpu_range.size,
                )
                .map_err(|e| format!("failed to insert adreno-830-kgsl-proxy: {e}"))?;

            base::info!(
                "SilicaVM ({}): registered qcom-sm8750 native MMIO devices \
                 (GENI UART {:#x} spi={}, RPMh {:#x}, TSENS0 {:#x}, TSENS1 {:#x}, \
                  UFS-PHY {:#x}, UFSHCI {:#x} spi={}, MDSS {:#x} spi={}, \
                  Adreno830 {:#x} spi={} gmu_hfi={} gmu={})",
                String::from_utf8_lossy(SILICAVM_BUILD_SIGNATURE).trim_end_matches('\0'),
                uart_range.base,
                uart_spi,
                rpmh_range.base,
                tsens0_range.base,
                tsens1_range.base,
                ufs_phy_range.base,
                ufs_range.base,
                ufs_spi,
                mdss_range.base,
                mdss_spi,
                gpu_range.base,
                kgsl_spi,
                gmu_hfi_spi,
                gmu_spi
            );
            Ok(())
        }
        other => Err(format!("unknown SILICAVM_PLATFORM '{other}'")),
    }
}

/// Build an uncompressed `newc` (`070701`) CPIO entry with 4-byte alignment padding.
fn append_newc_cpio_entry(out: &mut Vec<u8>, ino: u32, mode: u32, name: &str, data: &[u8]) {
    let namesize = name.len() + 1; // includes trailing NUL
    let hdr = format!(
        "070701{ino:08x}{mode:08x}00000000000000000000000100000000{:08x}00000000000000000000000000000000{namesize:08x}00000000",
        data.len() as u32
    );
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// Wrap raw CPIO bytes in a self-contained LZ4-legacy (`0x184c2102`) literal-only stream
/// so Linux `unpack_to_rootfs` seamlessly appends it after concatenated LZ4-legacy ramdisks.
fn wrap_lz4_legacy_literal_archive(raw: &[u8]) -> Vec<u8> {
    let mut blk = Vec::with_capacity(raw.len() + 16);
    let n = raw.len();
    if n < 15 {
        blk.push((n as u8) << 4);
    } else {
        blk.push(0xf0);
        let mut rem = n - 15;
        while rem >= 255 {
            blk.push(255);
            rem -= 255;
        }
        blk.push(rem as u8);
    }
    blk.extend_from_slice(raw);

    let mut out = Vec::with_capacity(8 + blk.len());
    out.extend_from_slice(&[0x02, 0x21, 0x4c, 0x18]); // LZ4 legacy magic
    out.extend_from_slice(&(blk.len() as u32).to_le_bytes());
    out.extend_from_slice(&blk);
    out
}

/// Optional bring-up-only (`SILICAVM_BRINGUP_LOGCAT=1`) in-RAM debug ramdisk overlay.
///
/// Injects `/force_debuggable` and `/adb_debug.prop` (`ro.debuggable=1`) right before the
/// `#BOOTCONFIG\n` trailer (preserving & updating bootconfig checksums) without touching a
/// single byte of the guest's UFS stock ROM or SELinux policy. Completely inactive (no-op)
/// in stealth/production mode.
pub fn maybe_inject_bringup_debug_ramdisk(
    mem: &GuestMemory,
    initrd_addr: GuestAddress,
    initrd_size: usize,
    max_size: usize,
) -> Result<usize, String> {
    let enabled = std::env::var("SILICAVM_BRINGUP_LOGCAT")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !enabled || initrd_size < 20 {
        return Ok(initrd_size);
    }

    const BC_MAGIC: &[u8; 12] = b"#BOOTCONFIG\n";
    let mut head = [0u8; 4];
    mem.read_exact_at_addr(&mut head, initrd_addr)
        .map_err(|e| format!("failed to read initrd header: {e}"))?;
    let is_lz4_legacy = head == [0x02, 0x21, 0x4c, 0x18];

    let mut tail = [0u8; 20];
    let tail_addr = initrd_addr
        .checked_add((initrd_size - 20) as u64)
        .ok_or_else(|| "initrd tail address overflow".to_string())?;
    mem.read_exact_at_addr(&mut tail, tail_addr)
        .map_err(|e| format!("failed to read initrd tail: {e}"))?;

    let (cpio_end, existing_bc) = if &tail[8..20] == BC_MAGIC {
        let bc_len = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]) as usize;
        if bc_len + 20 > initrd_size {
            return Err(format!("invalid bootconfig size {bc_len} > initrd_size {initrd_size}"));
        }
        let bc_start = initrd_size - 20 - bc_len;
        let mut bc_bytes = vec![0u8; bc_len];
        let bc_addr = initrd_addr
            .checked_add(bc_start as u64)
            .ok_or_else(|| "bootconfig address overflow".to_string())?;
        mem.read_exact_at_addr(&mut bc_bytes, bc_addr)
            .map_err(|e| format!("failed to read bootconfig: {e}"))?;
        (bc_start, Some(bc_bytes))
    } else {
        (initrd_size, None)
    };

    let mut cpio_raw = Vec::with_capacity(512);
    append_newc_cpio_entry(&mut cpio_raw, 1, 0o100644, "force_debuggable", b"");
    append_newc_cpio_entry(
        &mut cpio_raw,
        2,
        0o100644,
        "adb_debug.prop",
        b"ro.debuggable=1\nro.adb.secure=0\nro.force.debuggable=1\n",
    );
    append_newc_cpio_entry(&mut cpio_raw, 0, 0, "TRAILER!!!", b"");

    let mut patch = Vec::with_capacity(1024);
    if is_lz4_legacy {
        // Concatenate directly as a sibling LZ4-legacy stream (no leading zero padding,
        // matching how vendor_ramdisk + init_boot_ramdisk are concatenated in Android GKI).
        patch.extend_from_slice(&wrap_lz4_legacy_literal_archive(&cpio_raw));
        while (cpio_end + patch.len()) % 4 != 0 {
            patch.push(0);
        }
    } else {
        let pad = (4 - (cpio_end % 4)) % 4;
        patch.resize(pad, 0u8);
        patch.extend_from_slice(&cpio_raw);
    }

    if let Some(bc_bytes) = existing_bc {
        let bc_text = String::from_utf8_lossy(&bc_bytes);
        let mut new_bc = String::with_capacity(bc_bytes.len() + 64);
        for line in bc_text.trim_end_matches('\0').lines() {
            if line.trim().starts_with("androidboot.serialconsole") {
                continue;
            }
            new_bc.push_str(line);
            new_bc.push('\n');
        }
        let mut new_bc_bytes = new_bc.into_bytes();
        while new_bc_bytes.len() % 4 != 0 {
            new_bc_bytes.push(0);
        }
        let bc_len = new_bc_bytes.len() as u32;
        let bc_csum: u32 = new_bc_bytes.iter().fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)));
        patch.extend_from_slice(&new_bc_bytes);
        patch.extend_from_slice(&bc_len.to_le_bytes());
        patch.extend_from_slice(&bc_csum.to_le_bytes());
        patch.extend_from_slice(BC_MAGIC);
    }

    let new_total = cpio_end + patch.len();
    if new_total > max_size {
        return Err(format!(
            "bringup debug ramdisk ({new_total} B) exceeds initrd_max_size ({max_size} B)"
        ));
    }
    let write_addr = initrd_addr
        .checked_add(cpio_end as u64)
        .ok_or_else(|| "initrd patch address overflow".to_string())?;
    mem.write_all_at_addr(&patch, write_addr)
        .map_err(|e| format!("failed to write bringup debug ramdisk: {e}"))?;

    base::info!(
        "SilicaVM: injected in-RAM bring-up debug ramdisk (/force_debuggable + /adb_debug.prop, lz4_legacy={}, initrd {} -> {} bytes, UFS untouched)",
        is_lz4_legacy,
        initrd_size,
        new_total
    );
    Ok(new_total)
}

/// Sanitize (and optionally merge with an authentic OEM DTB) the emitted FDT
/// before `crosvm` writes it into guest RAM. Fails closed if any virtualization
/// marker survives the stealth audit.
pub fn transform_fdt_for_stealth(fdt_final: Vec<u8>) -> Result<Vec<u8>, String> {
    let Some(platform) = active_platform() else {
        return Ok(fdt_final);
    };

    let runtime_fdt = FdtBlob::from_bytes(&fdt_final)
        .map_err(|e| format!("SilicaVM stealth-fdt parse failed: {e}"))?;

    let mut blob = match std::env::var("SILICAVM_STEALTH_DTB")
        .ok()
        .filter(|s| !s.is_empty())
    {
        Some(dtb_path) => {
            let oem_bytes = std::fs::read(&dtb_path)
                .map_err(|e| format!("failed to read SILICAVM_STEALTH_DTB '{dtb_path}': {e}"))?;
            let oem_fdt = FdtBlob::from_bytes(&oem_bytes)
                .map_err(|e| format!("failed to parse OEM DTB '{dtb_path}': {e}"))?;
            base::info!(
                "SilicaVM: merged authentic OEM DTB '{}' ({} bytes) with live runtime FDT",
                dtb_path,
                oem_bytes.len()
            );
            FdtBlob::merge_oem_dtb(&oem_fdt, &runtime_fdt)
        }
        None => runtime_fdt,
    };

    if platform == "qcom-sm8750" {
        let ufs_spi = ALLOCATED_UFS_SPI.load(Ordering::SeqCst);
        let uart_spi = ALLOCATED_UART_SPI.load(Ordering::SeqCst);
        let kgsl_spi = ALLOCATED_KGSL_SPI.load(Ordering::SeqCst);
        let gmu_hfi_spi = ALLOCATED_GMU_HFI_SPI.load(Ordering::SeqCst);
        let gmu_spi = ALLOCATED_GMU_SPI.load(Ordering::SeqCst);
        let smmu_spi = ALLOCATED_SMMU_SPI.load(Ordering::SeqCst);
        let smmu_ctx_spi = ALLOCATED_SMMU_CTX_SPI.load(Ordering::SeqCst);
        let apps_smmu_spi = ALLOCATED_APPS_SMMU_SPI.load(Ordering::SeqCst);
        let apps_smmu_ctx_spi = ALLOCATED_APPS_SMMU_CTX_SPI.load(Ordering::SeqCst);
        let mdss_spi = ALLOCATED_MDSS_SPI.load(Ordering::SeqCst);
        let tlmm_spi = ALLOCATED_TLMM_SPI.load(Ordering::SeqCst);
        blob.inject_qcom_sm8750_nodes_with_all_irqs(
            (ufs_spi != u32::MAX).then_some(ufs_spi),
            (uart_spi != u32::MAX).then_some(uart_spi),
            (kgsl_spi != u32::MAX).then_some(kgsl_spi),
            (gmu_hfi_spi != u32::MAX).then_some(gmu_hfi_spi),
            (gmu_spi != u32::MAX).then_some(gmu_spi),
            (smmu_spi != u32::MAX).then_some(smmu_spi),
            (smmu_ctx_spi != u32::MAX).then_some(smmu_ctx_spi),
            (apps_smmu_spi != u32::MAX).then_some(apps_smmu_spi),
            (apps_smmu_ctx_spi != u32::MAX).then_some(apps_smmu_ctx_spi),
            (mdss_spi != u32::MAX).then_some(mdss_spi),
            (tlmm_spi != u32::MAX).then_some(tlmm_spi),
        );
        if SMC_BRIDGE_ACTIVE.load(Ordering::SeqCst) {
            blob.inject_qcom_sm8750_firmware_scm();
        }
        let i2c0_spi = ALLOCATED_I2C0_SPI.load(Ordering::SeqCst);
        if i2c0_spi != u32::MAX {
            blob.inject_qcom_sm8750_touch_i2c(i2c0_spi);
        }
        let ipcc_spi = ALLOCATED_IPCC_SPI.load(Ordering::SeqCst);
        if ipcc_spi != u32::MAX {
            blob.inject_qcom_sm8750_ipcc_glink(ipcc_spi);
        }
        let xhci_spi = ALLOCATED_XHCI_SPI.load(Ordering::SeqCst);
        if xhci_spi != u32::MAX {
            blob.inject_qcom_sm8750_xhci_net(xhci_spi);
        }
        let bt_uart_spi = ALLOCATED_BT_UART_SPI.load(Ordering::SeqCst);
        if bt_uart_spi != u32::MAX {
            blob.inject_qcom_sm8750_bt_hci(bt_uart_spi);
        }
        let pcie0_msi_spis: Vec<u32> = ALLOCATED_PCIE0_MSI_SPIS
            .iter()
            .map(|a| a.load(Ordering::SeqCst))
            .filter(|&s| s != u32::MAX)
            .collect();
        if !pcie0_msi_spis.is_empty() {
            blob.inject_qcom_sm8750_wlan_peach(&pcie0_msi_spis);
        }
    }

    let mut cfg = StealthConfig::default();
    let bringup_logcat = std::env::var("SILICAVM_BRINGUP_LOGCAT")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    cfg.keep_bringup_console = bringup_logcat
        || std::env::var("SILICAVM_BRINGUP_CONSOLE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    if bringup_logcat {
        // Only in explicit bring-up logcat mode: unlock AVB debug ramdisk gate so
        // stock Android 17 `init` loads `/debug_ramdisk/adb_debug.prop` (`ro.debuggable=1`)
        // and starts `service console` on `/dev/console` (`ttyAMA0`) with SELinux Enforcing.
        cfg.vbmeta_device_state = "unlocked".to_string();
        cfg.verified_boot_state = "orange".to_string();
        cfg.extra_bootargs
            .retain(|a| a != "androidboot.flash.locked=1");
        cfg.extra_bootargs
            .push("androidboot.flash.locked=0".to_string());
        cfg.extra_bootargs
            .push("androidboot.serialconsole=1".to_string());
    }

    let ident = SyntheticIdentity::from_env();
    let wifi_mac_str = SyntheticIdentity::format_mac(ident.wifi_mac);
    let bt_mac_str = SyntheticIdentity::format_mac(ident.bt_mac);
    base::info!(
        "SilicaVM: container identity (seed={}, serial={}, ufs_serial={}, wifi_mac={}, bt_mac={}, imei={}, android_id={})",
        ident.seed,
        ident.serial_number,
        ident.ufs_serial_hex,
        wifi_mac_str,
        bt_mac_str,
        ident.imei,
        ident.android_id,
    );
    cfg.serial_number = ident.serial_number;
    cfg.extra_bootargs
        .push(format!("androidboot.wifimacaddr={wifi_mac_str}"));
    cfg.extra_bootargs
        .push(format!("androidboot.btmacaddr={bt_mac_str}"));
    if let Ok(vbmeta_digest) = std::env::var("SILICAVM_VBMETA_DIGEST") {
        let trimmed = vbmeta_digest.trim();
        if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            cfg.extra_bootargs
                .push(format!("androidboot.vbmeta.digest={}", trimmed.to_ascii_lowercase()));
        }
    }
    if platform == "qcom-sm8750" {
        cfg.extra_bootargs
            .push("msm_drm.dsi_display0=qcom,mdss_dsi_sim_video:".to_string());
    }
    if platform == "qcom-sm8750" && (!cfg.keep_bringup_console || SMC_BRIDGE_ACTIVE.load(Ordering::SeqCst)) {
        cfg.extra_bootargs
            .push("earlycon=qcom_geni,0x00a9c000".to_string());
    }

    let removed = blob.sanitize(&cfg);
    let findings = blob.audit_stealth(DEFAULT_FORBIDDEN_MARKERS);
    if !findings.is_empty() {
        let summary: Vec<String> = findings
            .iter()
            .take(8)
            .map(|f| format!("{} (marker={})", f.path, f.marker))
            .collect();
        return Err(format!(
            "SilicaVM stealth FDT audit FAILED ({} leaked marker(s)): {}",
            findings.len(),
            summary.join(", ")
        ));
    }

    let clean = blob.to_bytes();
    base::info!(
        "SilicaVM: stealth FDT ready for '{}' (scrubbed {} virtual item(s), bringup_console={}, 0 audit findings, {} bytes)",
        platform,
        removed,
        cfg.keep_bringup_console,
        clean.len()
    );
    Ok(clean)
}
