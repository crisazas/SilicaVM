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
use devices::IrqEventSource;
use devices::IrqLevelEvent;
use devices::Suspendable;
use qcom_sm8750::build_sm8750_smem_image;
use qcom_sm8750::Sm8750GeniUart;
use qcom_sm8750::Sm8750RpmhStub;
use qcom_sm8750::Sm8750TcsrMutex;
use qcom_sm8750::Sm8750ThermalStub;
use qcom_sm8750::Sm8750UfsIceStub;
use qcom_sm8750::Sm8750UfsPhyStub;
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

/// Offset of `UTRLDBR` (UTP Transfer Request List Door Bell Register) in UFSHCI.
const UFSHCI_REG_UTRLDBR: u64 = 0x58;
const UFSHCI_REG_UICCMD: u64 = 0x90;
const UFSHCI_REG_UTMRLDBR: u64 = 0x78;

static ALLOCATED_UFS_SPI: AtomicU32 = AtomicU32::new(u32::MAX);
static ALLOCATED_UART_SPI: AtomicU32 = AtomicU32::new(u32::MAX);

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
    log_file: Option<File>,
    line_buf: Vec<u8>,
    irq_evt: Option<IrqLevelEvent>,
}

impl GeniUartAdapter {
    fn new(base: u64, irq_evt: Option<IrqLevelEvent>) -> Self {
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
            log_file,
            line_buf: Vec::with_capacity(256),
            irq_evt,
        }
    }

    fn drain_tx(&mut self) {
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
        self.inner
            .write(info.offset, width_from_len(data.len()), val);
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
    irq_evt: Option<IrqLevelEvent>,
    trace_budget: u32,
}

impl UfsDeviceAdapter {
    fn new(inner: Sm8750UfsIceStub, mem: GuestMemory, irq_evt: Option<IrqLevelEvent>) -> Self {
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
/// Skipping low SPIs (`0..47`) prevents IRQ-type collisions with Gunyah RM's
/// auto-generated `rm-rpc` / `gh_dbl` edge-triggered doorbells when stock OEM
/// kernels load `gh_dbl.ko` / `gh_rm_drv.ko` in parallel with `ufs-qcom.ko`.
const MIN_SILICAVM_SPI: u32 = 48;

fn allocate_level_spi(
    irq_chip: &mut dyn IrqChip,
    system_allocator: &mut SystemAllocator,
    label: &str,
) -> Result<(u32, IrqLevelEvent), String> {
    let mut spi = system_allocator
        .allocate_irq()
        .ok_or_else(|| format!("silicavm: failed to allocate GICv3 SPI for {label}"))?;
    while spi < MIN_SILICAVM_SPI {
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
            let (uart_spi, uart_evt) =
                allocate_level_spi(irq_chip, system_allocator, "sm8750-geni-uart")?;
            ALLOCATED_UART_SPI.store(uart_spi, Ordering::SeqCst);

            let uart = GeniUartAdapter::new(SM8750_GENI_UART_BASE, Some(uart_evt));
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
                allocate_level_spi(irq_chip, system_allocator, "sm8750-ufs-ice")?;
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

            mmio_bus
                .insert(
                    Arc::new(Mutex::new(ScratchMmioDevice::new(
                        "sm8750-ufs-aux",
                        SM8750_UFS_AUX_SIZE,
                    ))),
                    SM8750_UFS_AUX_BASE,
                    SM8750_UFS_AUX_SIZE,
                )
                .map_err(|e| format!("failed to insert sm8750-ufs-aux: {e}"))?;

            let tcsr = Sm8750TcsrMutex::new(SM8750_TCSR_MUTEX_BASE);
            let tcsr_range = tcsr.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(tcsr))),
                    tcsr_range.base,
                    tcsr_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-tcsr-mutex: {e}"))?;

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
                  UFS-PHY {:#x}, UFSHCI {:#x} spi={}, Adreno830 {:#x})",
                String::from_utf8_lossy(SILICAVM_BUILD_SIGNATURE).trim_end_matches('\0'),
                uart_range.base,
                uart_spi,
                rpmh_range.base,
                tsens0_range.base,
                tsens1_range.base,
                ufs_phy_range.base,
                ufs_range.base,
                ufs_spi,
                gpu_range.base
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
        blob.inject_qcom_sm8750_nodes_with_irqs(
            (ufs_spi != u32::MAX).then_some(ufs_spi),
            (uart_spi != u32::MAX).then_some(uart_spi),
        );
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
    if platform == "qcom-sm8750" && !cfg.keep_bringup_console {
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
