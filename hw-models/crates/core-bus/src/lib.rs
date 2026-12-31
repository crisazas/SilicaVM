// SPDX-License-Identifier: GPL-3.0-only

//! Core hardware-model interfaces for `SilicaVM`.
//!
//! Every emulated SoC block, GPU command-stream proxy, and security provider
//! implements these narrow traits so they stay completely independent of the
//! physical host phone and can attach cleanly to `crosvm` (or another VMM).

/// Guest physical address space range owned by an MMIO device model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioRange {
    pub base: u64,
    pub size: u64,
}

/// Access width for a trapped MMIO register read or write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessWidth {
    U8,
    U16,
    U32,
    U64,
}

/// Result of handling an ARM64 `SMC` or `HVC` trap from the guest kernel.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SmcResult {
    pub x0: u64,
    pub x1: u64,
    pub x2: u64,
    pub x3: u64,
}

/// Trait implemented by every native SoC MMIO hardware model (zero `virtio`).
pub trait MmioDevice: Send {
    /// Human-readable device identifier for diagnostics (never exposed to guest).
    fn debug_label(&self) -> &'static str;

    /// Guest physical MMIO window handled by this device.
    fn mmio_range(&self) -> MmioRange;

    /// Handle a guest MMIO register read at `offset` relative to `mmio_range().base`.
    fn read(&mut self, offset: u64, width: AccessWidth) -> u64;

    /// Handle a guest MMIO register write at `offset` relative to `mmio_range().base`.
    fn write(&mut self, offset: u64, width: AccessWidth, value: u64);
}

/// Trait implemented by TrustZone / QSEE / Samsung Hypervisor trap handlers.
pub trait SmcHandler: Send {
    /// Returns true if this handler owns the given ARM SMCCC function ID.
    fn handles_fid(&self, fid: u32) -> bool;

    /// Execute the trapped SMC/HVC call with guest registers `x0..=x7`.
    fn handle_smc(&mut self, args: [u64; 8]) -> SmcResult;
}

/// Pluggable StrongBox attestation mode selected by a guest profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrongBoxMode {
    /// Emulated StrongBox backed by a local user-provided keybox (gitignored).
    EmuKeybox,
    /// Proxies KeyMint attestation to the physical locked-bootloader host StrongBox.
    HostBridge,
}

/// Trait implemented by same-silicon GPU proxies (e.g. Adreno KGSL or Mali JM).
pub trait GpuHostBackend: Send {
    /// GPU family identifier (e.g. `"adreno-8xx"`, `"mali-valhall-jm"`).
    fn family(&self) -> &'static str;

    /// Submit a translated native user-mode command buffer to the physical host GPU.
    fn submit_command_buffer(&mut self, gpu_va: u64, len_bytes: usize) -> Result<u64, &'static str>;

    /// Wait for a previously submitted fence token to retire.
    fn wait_fence(&mut self, fence: u64, timeout_ms: u32) -> Result<(), &'static str>;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyReg(u64);

    impl MmioDevice for DummyReg {
        fn debug_label(&self) -> &'static str {
            "dummy-reg"
        }

        fn mmio_range(&self) -> MmioRange {
            MmioRange {
                base: 0x0100_0000,
                size: 0x1000,
            }
        }

        fn read(&mut self, _offset: u64, _width: AccessWidth) -> u64 {
            self.0
        }

        fn write(&mut self, _offset: u64, _width: AccessWidth, value: u64) {
            self.0 = value;
        }
    }

    #[test]
    fn mmio_read_write_roundtrip() {
        let mut dev = DummyReg(0);
        assert_eq!(dev.mmio_range().size, 0x1000);
        dev.write(0x10, AccessWidth::U32, 0xDEAD_BEEF);
        assert_eq!(dev.read(0x10, AccessWidth::U32), 0xDEAD_BEEF);
    }
}
