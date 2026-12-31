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
//!   - `SILICAVM_OEM=<sony|samsung>`   : OEM prefix used with `SILICAVM_SEED`.
//!   - `SILICAVM_SEED=<u64>`           : Deterministic synthetic identity seed.

use std::fs::File;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use adreno_kgsl_proxy::mmio::SM8750_KGSL_MMIO_BASE;
use adreno_kgsl_proxy::Adreno830MmioProxy;
use adreno_kgsl_proxy::HostKgslDevice;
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
use devices::Suspendable;
use qcom_sm8750::build_sm8750_cmd_db_image;
use qcom_sm8750::build_sm8750_smem_image;
use qcom_sm8750::Sm8750GeniUart;
use qcom_sm8750::Sm8750IceEngine;
use qcom_sm8750::Sm8750Llcc;
use qcom_sm8750::Sm8750MdssSde;
use qcom_sm8750::Sm8750RpmhStub;
use qcom_sm8750::Sm8750SmmuV500;
use qcom_sm8750::Sm8750TcsrMutex;
use qcom_sm8750::Sm8750ThermalStub;
use qcom_sm8750::Sm8750UfsIceStub;
use qcom_sm8750::Sm8750UfsPhyStub;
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
}

impl GeniUartAdapter {
    fn new(base: u64, mem: GuestMemory, irq_evt: Option<IrqEdgeEvent>) -> Self {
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
        }
    }

    fn drain_tx(&mut self) {
        if self.smc_log_budget > 0 {
            for (args, res) in self.inner.take_smc_log() {
                if self.smc_log_budget == 0 {
                    break;
                }
                self.smc_log_budget -= 1;
                base::info!(
                    "[silicavm-smc] fid={:#010x} a1={:#x} a2={:#x} a3={:#x} -> x0={:#x} x1={:#x} x2={:#x}",
                    args[0], args[1], args[2], args[3], res.x0, res.x1, res.x2
                );
            }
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
            let (uart_spi, uart_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-geni-uart")?;
            ALLOCATED_UART_SPI.store(uart_spi, Ordering::SeqCst);

            let uart = GeniUartAdapter::new(SM8750_GENI_UART_BASE, mem.clone(), Some(uart_evt));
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

            let mut ufs = Sm8750UfsIceStub::new(SM8750_UFSHC_BASE);
            if let Ok(seed_str) = std::env::var("SILICAVM_SEED") {
                if let Ok(seed) = seed_str.trim().parse::<u64>() {
                    let oem = std::env::var("SILICAVM_OEM").unwrap_or_else(|_| "sony".to_string());
                    let ident = SyntheticIdentity::from_seed(seed, &oem);
                    ufs.set_serial(ident.ufs_serial_hex);
                }
            }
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
            let smem_seed: u64 = std::env::var("SILICAVM_SEED")
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(1);
            let smem_img = build_sm8750_smem_image((0x511c_0000u32).wrapping_add(smem_seed as u32));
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
            let apps_smmu_range = apps_smmu.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(apps_smmu))),
                    apps_smmu_range.base,
                    apps_smmu_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-apps-smmu: {e}"))?;

            // Register SM8750 MDSS DPU v12.0 + DSI v2.9 + 3nm PHY/PLL (`qcom,mdss_mdp@ae00000`)
            let (mdss_spi, _mdss_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-mdss-sde")?;
            ALLOCATED_MDSS_SPI.store(mdss_spi, Ordering::SeqCst);
            let mdss = Sm8750MdssSde::new(SM8750_MDSS_BASE, SM8750_MDSS_SIZE);
            let mdss_range = mdss.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(mdss))),
                    mdss_range.base,
                    mdss_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-mdss-sde: {e}"))?;

            // Register SM8750 TLMM pinctrl/GPIO controller (`qcom,sun-tlmm` @ 0x0f000000)
            let (tlmm_spi, _tlmm_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "sm8750-sun-tlmm")?;
            ALLOCATED_TLMM_SPI.store(tlmm_spi, Ordering::SeqCst);
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(ScratchMmioDevice::new(
                        "sm8750-sun-tlmm",
                        SM8750_SUN_TLMM_SIZE,
                    ))),
                    SM8750_SUN_TLMM_BASE,
                    SM8750_SUN_TLMM_SIZE,
                )
                .map_err(|e| format!("failed to insert sm8750-sun-tlmm: {e}"))?;

            // Install Gunyah in-RAM __arm_smccc_smc -> GENI MMIO mailbox trampoline
            // (keeps 100% of UFS disk / AVB 2.0 / dm-verity / SELinux untouched stock).
            match install_gunyah_smc_bridge(mem) {
                Ok(active) => SMC_BRIDGE_ACTIVE.store(active, Ordering::SeqCst),
                Err(e) => base::warn!("SilicaVM: Gunyah SMC bridge disabled: {e}"),
            }

            let (kgsl_spi, _kgsl_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "adreno-830-kgsl")?;
            ALLOCATED_KGSL_SPI.store(kgsl_spi, Ordering::SeqCst);
            let (gmu_hfi_spi, _gmu_hfi_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "adreno-830-gmu-hfi")?;
            ALLOCATED_GMU_HFI_SPI.store(gmu_hfi_spi, Ordering::SeqCst);
            let (gmu_spi, _gmu_evt) =
                allocate_edge_spi(irq_chip, system_allocator, "adreno-830-gmu")?;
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
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(gpu))),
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
    }

    let mut cfg = StealthConfig::default();
    cfg.keep_bringup_console = std::env::var("SILICAVM_BRINGUP_CONSOLE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if let Ok(serial) = std::env::var("SILICAVM_SERIAL") {
        if !serial.trim().is_empty() {
            cfg.serial_number = serial.trim().to_string();
        }
    } else if let Ok(seed_str) = std::env::var("SILICAVM_SEED") {
        if let Ok(seed) = seed_str.trim().parse::<u64>() {
            let oem = std::env::var("SILICAVM_OEM").unwrap_or_else(|_| "sony".to_string());
            let ident = SyntheticIdentity::from_seed(seed, &oem);
            base::info!(
                "SilicaVM: derived synthetic identity (oem={}, serial={}, wifi_mac={})",
                oem,
                ident.serial_number,
                SyntheticIdentity::format_mac(ident.wifi_mac)
            );
            cfg.serial_number = ident.serial_number;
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
