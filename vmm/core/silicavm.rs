// SPDX-License-Identifier: GPL-3.0-only

//! SilicaVM stealth platform bridge for `crosvm` (`aarch64`).
//!
//! Attaches reusable Rust hardware models from `hw-models/` directly onto
//! `crosvm`'s `mmio_bus` and sanitizes/merges the guest Flattened Device Tree
//! via `stealth-fdt` before it is written into guest memory.
//!
//! Controlled via environment variables (keeping upstream `crosvm` patches minimal):
//!   - `SILICAVM_PLATFORM=qcom-sm8750` : Enables SM8750 MMIO models + stealth FDT pass.
//!   - `SILICAVM_STEALTH_DTB=<path>`   : Optional authentic OEM DTB to merge with live runtime FDT.
//!   - `SILICAVM_UART_LOG=<path>`      : Optional file capturing Qualcomm GENI UART TX bytes.
//!   - `SILICAVM_SERIAL=<string>`      : Optional synthetic `androidboot.serialno` override.

use std::fs::File;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Arc;

use adreno_kgsl_proxy::mmio::SM8750_KGSL_MMIO_BASE;
use adreno_kgsl_proxy::Adreno830MmioProxy;
use core_bus::AccessWidth;
use core_bus::MmioDevice;
use devices::Bus;
use devices::BusAccessInfo;
use devices::BusDevice;
use devices::CrosvmDeviceId;
use devices::DeviceId;
use devices::Suspendable;
use qcom_sm8750::Sm8750GeniUart;
use qcom_sm8750::Sm8750RpmhStub;
use qcom_sm8750::Sm8750ThermalStub;
use qcom_sm8750::Sm8750UfsIceStub;
use security::SyntheticIdentity;
use snapshot::AnySnapshot;
use stealth_fdt::FdtBlob;
use stealth_fdt::StealthConfig;
use stealth_fdt::DEFAULT_FORBIDDEN_MARKERS;
use sync::Mutex;

/// Marker string embedded in the compiled `crosvm` binary for runtime pre-flight verification.
#[used]
#[no_mangle]
pub static SILICAVM_BUILD_SIGNATURE: &[u8] = b"SILICAVM_STEALTH_PLATFORM=qcom-sm8750\0";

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
}

impl GeniUartAdapter {
    fn new(base: u64) -> Self {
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

/// Active SilicaVM platform ID from `SILICAVM_PLATFORM`, if enabled.
pub fn active_platform() -> Option<String> {
    std::env::var("SILICAVM_PLATFORM")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Register native SoC MMIO devices onto `crosvm`'s `mmio_bus` when
/// `SILICAVM_PLATFORM` is set (zero `virtio` devices exposed to the guest).
pub fn register_platform_devices(mmio_bus: &Bus) -> Result<(), String> {
    let Some(platform) = active_platform() else {
        return Ok(());
    };

    match platform.as_str() {
        "qcom-sm8750" => {
            let uart = GeniUartAdapter::new(0x00a9_0000);
            let uart_range = uart.inner.mmio_range();
            mmio_bus
                .insert(Arc::new(Mutex::new(uart)), uart_range.base, uart_range.size)
                .map_err(|e| format!("failed to insert sm8750-geni-uart: {e}"))?;

            let rpmh = Sm8750RpmhStub::new(0x17a0_0000, 0x10000);
            let rpmh_range = rpmh.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(rpmh))),
                    rpmh_range.base,
                    rpmh_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-rpmh-rsc: {e}"))?;

            let thermal = Sm8750ThermalStub::new(0x0c26_3000, 16);
            let thermal_range = thermal.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(thermal))),
                    thermal_range.base,
                    thermal_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-tsens: {e}"))?;

            let ufs = Sm8750UfsIceStub::new(0x01d8_4000);
            let ufs_range = ufs.mmio_range();
            mmio_bus
                .insert(
                    Arc::new(Mutex::new(MmioDeviceAdapter::new(ufs))),
                    ufs_range.base,
                    ufs_range.size,
                )
                .map_err(|e| format!("failed to insert sm8750-ufs-ice: {e}"))?;

            let gpu = Adreno830MmioProxy::new(SM8750_KGSL_MMIO_BASE);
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
                 (GENI UART {:#x}, RPMh {:#x}, TSENS {:#x}, UFSHCI {:#x}, Adreno830 {:#x})",
                String::from_utf8_lossy(SILICAVM_BUILD_SIGNATURE).trim_end_matches('\0'),
                uart_range.base,
                rpmh_range.base,
                thermal_range.base,
                ufs_range.base,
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

    let mut blob = match std::env::var("SILICAVM_STEALTH_DTB").ok().filter(|s| !s.is_empty()) {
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
        blob.inject_qcom_sm8750_nodes();
    }

    let mut cfg = StealthConfig::default();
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
            .push("earlycon=qcom_geni,0x00a90000".to_string());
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
        "SilicaVM: stealth FDT ready for '{}' (scrubbed {} virtual item(s), 0 audit findings, {} bytes)",
        platform,
        removed,
        clean.len()
    );
    Ok(clean)
}
