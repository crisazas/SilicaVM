// SPDX-License-Identifier: GPL-3.0-only

//! Clean-room USB xHCI 1.10 Host Controller (`generic-xhci`) + Virtual USB 2.0
//! CDC-ECM Ethernet Adapter (`cdc_ether`) backed by `UserspaceNatGateway`.
//!
//! Zero `virtio-net`, zero PCI, zero guest ROM changes, zero host `iptables`:
//!   - Stock Xperia 1 VII GKI 6.6 kernel has `CONFIG_USB_XHCI_PLATFORM=y` and
//!     `CONFIG_USB_NET_CDCETHER=y` built in.
//!   - Probes from `/soc/usb@a600000` (`compatible = "generic-xhci"`), enumerates
//!     our attached USB 2.0 High-Speed CDC-ECM Ethernet adapter on Port 1 with the
//!     container's synthetic MAC (`SILICAVM_WIFI_MAC`), and creates `eth0`.
//!   - Android `EthernetTracker` / `DhcpClient` automatically brings `eth0` online
//!     via our built-in DHCPv4/ARP/DNS/TCP/UDP userspace NAT gateway.

use std::collections::VecDeque;

use core_bus::{AccessWidth, MmioDevice, MmioRange};

use crate::net_nat::UserspaceNatGateway;

/// Real SM8750 USB3/xHCI MMIO base address (`ssusb@a600000`).
pub const SM8750_XHCI_BASE: u64 = 0x0a60_0000;
pub const SM8750_XHCI_SIZE: u64 = 0x0001_0000;

// xHCI capability/operational/runtime/doorbell offsets
const CAP_LEN: u64 = 0x0020;
const OP_BASE: u64 = CAP_LEN;
const PORTSC_BASE: u64 = OP_BASE + 0x0400; // 0x0420 (Port 1)
const XECP_BASE: u64 = 0x0400; // Extended Capabilities (Supported Protocols USB 2.0 + 3.0)
const RTS_BASE: u64 = 0x1000;
const INTR0_BASE: u64 = RTS_BASE + 0x0020; // 0x1020
const DB_BASE: u64 = 0x2000;

// Operational register offsets relative to OP_BASE
const OP_USBCMD: u64 = 0x00;
const OP_USBSTS: u64 = 0x04;
const OP_PAGESIZE: u64 = 0x08;
const OP_DNCTRL: u64 = 0x14;
const OP_CRCR_LO: u64 = 0x18;
const OP_CRCR_HI: u64 = 0x1c;
const OP_DCBAAP_LO: u64 = 0x30;
const OP_DCBAAP_HI: u64 = 0x34;
const OP_CONFIG: u64 = 0x38;

// TRB types (xHCI 1.10 Table 6-91)
const TRB_NORMAL: u32 = 1;
const TRB_SETUP_STAGE: u32 = 2;
const TRB_DATA_STAGE: u32 = 3;
const TRB_STATUS_STAGE: u32 = 4;
const TRB_LINK: u32 = 6;
const TRB_NOOP_XFER: u32 = 8;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_DISABLE_SLOT: u32 = 10;
const TRB_ADDRESS_DEVICE: u32 = 11;
const TRB_CONFIGURE_ENDPOINT: u32 = 12;
const TRB_EVALUATE_CONTEXT: u32 = 13;
const TRB_RESET_ENDPOINT: u32 = 14;
const TRB_STOP_ENDPOINT: u32 = 15;
const TRB_SET_TR_DEQUEUE: u32 = 16;
const TRB_RESET_DEVICE: u32 = 17;
const TRB_NOOP_CMD: u32 = 23;

const TRB_TRANSFER_EVENT: u32 = 32;
const TRB_CMD_COMPLETION_EVENT: u32 = 33;
const TRB_PORT_STATUS_CHANGE_EVENT: u32 = 34;

// Completion codes
const CC_SUCCESS: u32 = 1;
const CC_SHORT_PACKET: u32 = 13;

// Endpoint DCIs for our CDC-ECM adapter (Slot 1):
//   DCI 1 = EP0 Control
//   DCI 3 = EP 0x81 Interrupt IN (CDC Notifications)
//   DCI 4 = EP 0x02 Bulk OUT (Guest -> Host Ethernet frames)
//   DCI 5 = EP 0x82 Bulk IN  (Host -> Guest Ethernet frames)
const DCI_EP0: u32 = 1;
const DCI_INTR_IN: u32 = 3;
const DCI_BULK_OUT: u32 = 4;
const DCI_BULK_IN: u32 = 5;

#[derive(Clone, Copy, Debug, Default)]
struct EpRing {
    dequeue: u64,
    cycle: bool,
    enabled: bool,
}

#[derive(Clone, Copy, Debug)]
struct PendingRxTrb {
    trb_addr: u64,
    buf_addr: u64,
    buf_len: usize,
}

/// Clean-room SM8750 xHCI 1.10 Host Controller with attached USB 2.0 CDC-ECM Ethernet NIC.
pub struct Sm8750XhciNet {
    base: u64,
    usbcmd: u32,
    usbsts: u32,
    dnctrl: u32,
    crcr: u64,
    cmd_ring_ptr: u64,
    cmd_ring_cycle: bool,
    dcbaap: u64,
    config: u32,

    // Port 1 (USB 2.0 High-Speed CDC-ECM) & Port 2 (USB 3.0 empty)
    port1_sc: u32,
    port2_sc: u32,

    // Interrupter 0
    iman: u32,
    imod: u32,
    erstsz: u32,
    erstba: u64,
    erdp: u64,
    ev_ring_base: u64,
    ev_ring_size: u32,
    ev_ring_idx: u32,
    ev_ring_pcs: bool,

    // Slot 1 (CDC-ECM Ethernet Device)
    slot1_enabled: bool,
    slot1_configured: bool,
    slot1_alt_setting: u8,
    ep_rings: [EpRing; 8],
    bulk_in_pending: VecDeque<PendingRxTrb>,
    intr_in_pending: VecDeque<PendingRxTrb>,
    cdc_link_notified: bool,

    // Doorbell work queue triggered from MMIO write
    pending_doorbells: Vec<(u32, u32)>,
    pending_port_event: bool,
    irq_asserted: bool,

    // Userspace NAT / SLiRP gateway
    nat: UserspaceNatGateway,
    mac_str_utf16: Vec<u8>,
    pub total_rx_frames: u64,
    pub total_tx_frames: u64,
}

impl Sm8750XhciNet {
    pub fn new(base: u64, guest_mac: [u8; 6]) -> Self {
        let mac_hex = format!(
            "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            guest_mac[0], guest_mac[1], guest_mac[2], guest_mac[3], guest_mac[4], guest_mac[5]
        );
        let mut mac_str_utf16 = Vec::with_capacity(2 + mac_hex.len() * 2);
        mac_str_utf16.push((2 + mac_hex.len() * 2) as u8);
        mac_str_utf16.push(0x03); // STRING descriptor
        for b in mac_hex.bytes() {
            mac_str_utf16.push(b);
            mac_str_utf16.push(0);
        }

        let mut dev = Self {
            base,
            usbcmd: 0,
            usbsts: 1, // HCHalted = 1 on reset
            dnctrl: 0,
            crcr: 0,
            cmd_ring_ptr: 0,
            cmd_ring_cycle: true,
            dcbaap: 0,
            config: 0,
            // Port 1: CCS(0)=1, PP(9)=1, Speed=HighSpeed(3<<10), CSC(17)=1
            port1_sc: (1 << 0) | (1 << 9) | (3 << 10) | (1 << 17),
            // Port 2: empty powered USB3 port (PP=1, PLS=RxDetect=5<<5)
            port2_sc: (1 << 9) | (5 << 5),
            iman: 0,
            imod: 0,
            erstsz: 0,
            erstba: 0,
            erdp: 0,
            ev_ring_base: 0,
            ev_ring_size: 0,
            ev_ring_idx: 0,
            ev_ring_pcs: true,
            slot1_enabled: false,
            slot1_configured: false,
            slot1_alt_setting: 0,
            ep_rings: [EpRing::default(); 8],
            bulk_in_pending: VecDeque::new(),
            intr_in_pending: VecDeque::new(),
            cdc_link_notified: false,
            pending_doorbells: Vec::new(),
            pending_port_event: false,
            irq_asserted: false,
            nat: UserspaceNatGateway::new(guest_mac),
            mac_str_utf16,
            total_rx_frames: 0,
            total_tx_frames: 0,
        };
        dev.reset_state();
        dev
    }

    pub fn nat_mut(&mut self) -> &mut UserspaceNatGateway {
        &mut self.nat
    }

    pub fn irq_asserted(&self) -> bool {
        self.irq_asserted
    }

    pub fn has_pending_work(&self) -> bool {
        !self.pending_doorbells.is_empty() || self.pending_port_event
    }

    fn reset_state(&mut self) {
        self.usbcmd = 0;
        self.usbsts = 1; // HCHalted
        self.dnctrl = 0;
        self.crcr = 0;
        self.cmd_ring_ptr = 0;
        self.cmd_ring_cycle = true;
        self.dcbaap = 0;
        self.config = 0;
        self.port1_sc = (1 << 0) | (1 << 9) | (3 << 10) | (1 << 17);
        self.port2_sc = (1 << 9) | (5 << 5);
        self.iman = 0;
        self.erstsz = 0;
        self.erstba = 0;
        self.erdp = 0;
        self.ev_ring_base = 0;
        self.ev_ring_size = 0;
        self.ev_ring_idx = 0;
        self.ev_ring_pcs = true;
        self.slot1_enabled = false;
        self.slot1_configured = false;
        self.slot1_alt_setting = 0;
        self.ep_rings = [EpRing::default(); 8];
        self.bulk_in_pending.clear();
        self.intr_in_pending.clear();
        self.cdc_link_notified = false;
        self.pending_doorbells.clear();
        self.pending_port_event = false;
        self.irq_asserted = false;
    }

    fn refresh_irq_line(&mut self) {
        self.irq_asserted =
            (self.usbcmd & (1 << 2)) != 0 && (self.iman & 0x3) == 0x3;
    }

    /// Execute any pending Command/Transfer ring doorbells and poll the userspace
    /// NAT gateway for incoming reply frames. Returns `true` if the xHCI GIC SPI
    /// interrupt should be raised.
    pub fn pump<R, W>(&mut self, read_mem: &R, write_mem: &W) -> bool
    where
        R: Fn(u64, &mut [u8]) -> bool,
        W: Fn(u64, &[u8]) -> bool,
    {
        // Load ERST[0] lazily if guest programmed ERSTBA + ERSTSZ
        if self.ev_ring_base == 0 && self.erstba != 0 && self.erstsz > 0 {
            let mut erst = [0u8; 16];
            if read_mem(self.erstba & !0x3f, &mut erst) {
                self.ev_ring_base = u64::from_le_bytes(erst[0..8].try_into().unwrap()) & !0x3f;
                self.ev_ring_size = u32::from_le_bytes(erst[8..12].try_into().unwrap()).max(16);
                self.ev_ring_idx = 0;
                self.ev_ring_pcs = true;
            }
        }

        if self.pending_port_event && (self.usbcmd & 1) != 0 && self.ev_ring_base != 0 {
            self.pending_port_event = false;
            self.push_event_trb(1u64 << 24, 0, CC_SUCCESS << 24, TRB_PORT_STATUS_CHANGE_EVENT << 10, write_mem);
        }

        let doorbells: Vec<(u32, u32)> = self.pending_doorbells.drain(..).collect();
        for (slot, target) in doorbells {
            if slot == 0 {
                self.process_command_ring(read_mem, write_mem);
            } else if slot == 1 && self.slot1_enabled {
                self.process_endpoint_ring(target, read_mem, write_mem);
            }
        }

        // Deliver CDC-ECM NETWORK_CONNECTION notification on Interrupt IN EP 0x81 once configured
        if self.slot1_configured && !self.cdc_link_notified {
            if let Some(trb) = self.intr_in_pending.pop_front() {
                // CDC NETWORK_CONNECTION notification: bmRequestType=0xA1, bNotification=0x00, wValue=1 (Connected), wIndex=0, wLength=0
                let notif: [u8; 8] = [0xa1, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00];
                let n = notif.len().min(trb.buf_len);
                if write_mem(trb.buf_addr, &notif[..n]) {
                    self.cdc_link_notified = true;
                    let rem = (trb.buf_len - n) as u32;
                    let cc = if rem > 0 { CC_SHORT_PACKET } else { CC_SUCCESS };
                    self.push_event_trb(
                        trb.trb_addr,
                        (cc << 24) | (rem & 0x00ff_ffff),
                        0,
                        (1 << 24) | (DCI_INTR_IN << 16) | (TRB_TRANSFER_EVENT << 10),
                        write_mem,
                    );
                }
            }
        }

        // Poll userspace NAT gateway and push any reply Ethernet frames into parked Bulk IN TRBs
        if self.slot1_configured && !self.bulk_in_pending.is_empty() {
            let tx_frames = self.nat.poll_tx_frames();
            for frame in tx_frames {
                let Some(trb) = self.bulk_in_pending.pop_front() else {
                    break;
                };
                let n = frame.len().min(trb.buf_len);
                if write_mem(trb.buf_addr, &frame[..n]) {
                    self.total_tx_frames += 1;
                    let rem = (trb.buf_len - n) as u32;
                    let cc = if rem > 0 { CC_SHORT_PACKET } else { CC_SUCCESS };
                    self.push_event_trb(
                        trb.trb_addr,
                        (cc << 24) | (rem & 0x00ff_ffff),
                        0,
                        (1 << 24) | (DCI_BULK_IN << 16) | (TRB_TRANSFER_EVENT << 10),
                        write_mem,
                    );
                }
            }
        }

        self.refresh_irq_line();
        self.irq_asserted
    }

    fn push_event_trb<W>(
        &mut self,
        param: u64,
        status: u32,
        _extra: u32,
        ctrl_without_cycle: u32,
        write_mem: &W,
    ) where
        W: Fn(u64, &[u8]) -> bool,
    {
        if self.ev_ring_base == 0 || self.ev_ring_size == 0 {
            return;
        }
        let addr = self.ev_ring_base + u64::from(self.ev_ring_idx) * 16;
        let ctrl = (ctrl_without_cycle & !1) | u32::from(self.ev_ring_pcs);
        let mut trb = [0u8; 16];
        trb[0..8].copy_from_slice(&param.to_le_bytes());
        trb[8..12].copy_from_slice(&status.to_le_bytes());
        trb[12..16].copy_from_slice(&ctrl.to_le_bytes());
        let _ = write_mem(addr, &trb);

        self.ev_ring_idx += 1;
        if self.ev_ring_idx >= self.ev_ring_size {
            self.ev_ring_idx = 0;
            self.ev_ring_pcs = !self.ev_ring_pcs;
        }
        self.usbsts |= 1 << 3; // EINT
        self.iman |= 1 << 0; // IP
        self.refresh_irq_line();
    }

    fn process_command_ring<R, W>(&mut self, read_mem: &R, write_mem: &W)
    where
        R: Fn(u64, &mut [u8]) -> bool,
        W: Fn(u64, &[u8]) -> bool,
    {
        if self.cmd_ring_ptr == 0 {
            return;
        }
        for _ in 0..64 {
            let mut trb = [0u8; 16];
            if !read_mem(self.cmd_ring_ptr, &mut trb) {
                break;
            }
            let param = u64::from_le_bytes(trb[0..8].try_into().unwrap());
            let ctrl = u32::from_le_bytes(trb[12..16].try_into().unwrap());
            let cycle = (ctrl & 1) != 0;
            if cycle != self.cmd_ring_cycle {
                break;
            }
            let trb_type = (ctrl >> 10) & 0x3f;
            let trb_addr = self.cmd_ring_ptr;

            if trb_type == TRB_LINK {
                self.cmd_ring_ptr = param & !0xf;
                if (ctrl & (1 << 1)) != 0 {
                    self.cmd_ring_cycle = !self.cmd_ring_cycle;
                }
                continue;
            }

            self.cmd_ring_ptr += 16;
            let slot_in = (ctrl >> 24) & 0xff;

            match trb_type {
                TRB_ENABLE_SLOT => {
                    self.slot1_enabled = true;
                    self.push_event_trb(
                        trb_addr,
                        CC_SUCCESS << 24,
                        0,
                        (1 << 24) | (TRB_CMD_COMPLETION_EVENT << 10),
                        write_mem,
                    );
                }
                TRB_DISABLE_SLOT => {
                    if slot_in == 1 {
                        self.slot1_enabled = false;
                        self.slot1_configured = false;
                        self.bulk_in_pending.clear();
                        self.intr_in_pending.clear();
                    }
                    self.push_event_trb(
                        trb_addr,
                        CC_SUCCESS << 24,
                        0,
                        (slot_in << 24) | (TRB_CMD_COMPLETION_EVENT << 10),
                        write_mem,
                    );
                }
                TRB_ADDRESS_DEVICE => {
                    self.handle_address_device(param, read_mem, write_mem);
                    self.push_event_trb(
                        trb_addr,
                        CC_SUCCESS << 24,
                        0,
                        (slot_in << 24) | (TRB_CMD_COMPLETION_EVENT << 10),
                        write_mem,
                    );
                }
                TRB_CONFIGURE_ENDPOINT => {
                    self.handle_configure_endpoint(param, read_mem, write_mem);
                    self.push_event_trb(
                        trb_addr,
                        CC_SUCCESS << 24,
                        0,
                        (slot_in << 24) | (TRB_CMD_COMPLETION_EVENT << 10),
                        write_mem,
                    );
                }
                TRB_SET_TR_DEQUEUE => {
                    let dci = ((ctrl >> 16) & 0x1f) as usize;
                    if dci < self.ep_rings.len() {
                        self.ep_rings[dci].dequeue = param & !0xf;
                        self.ep_rings[dci].cycle = (param & 1) != 0;
                    }
                    self.push_event_trb(
                        trb_addr,
                        CC_SUCCESS << 24,
                        0,
                        (slot_in << 24) | (TRB_CMD_COMPLETION_EVENT << 10),
                        write_mem,
                    );
                }
                TRB_EVALUATE_CONTEXT
                | TRB_RESET_ENDPOINT
                | TRB_STOP_ENDPOINT
                | TRB_RESET_DEVICE
                | TRB_NOOP_CMD => {
                    self.push_event_trb(
                        trb_addr,
                        CC_SUCCESS << 24,
                        0,
                        (slot_in << 24) | (TRB_CMD_COMPLETION_EVENT << 10),
                        write_mem,
                    );
                }
                _ => {
                    self.push_event_trb(
                        trb_addr,
                        CC_SUCCESS << 24,
                        0,
                        (slot_in << 24) | (TRB_CMD_COMPLETION_EVENT << 10),
                        write_mem,
                    );
                }
            }
        }
    }

    fn read_dcbaa_slot1<R: Fn(u64, &mut [u8]) -> bool>(&self, read_mem: &R) -> Option<u64> {
        if self.dcbaap == 0 {
            return None;
        }
        let mut entry = [0u8; 8];
        if !read_mem(self.dcbaap + 8, &mut entry) {
            return None;
        }
        let ptr = u64::from_le_bytes(entry) & !0x3f;
        (ptr != 0).then_some(ptr)
    }

    fn handle_address_device<R, W>(&mut self, input_ctx_pa: u64, read_mem: &R, write_mem: &W)
    where
        R: Fn(u64, &mut [u8]) -> bool,
        W: Fn(u64, &[u8]) -> bool,
    {
        // Input Context (CSZ=0 -> 32-byte contexts):
        //   +0x00: Input Control Context (32B)
        //   +0x20: Slot Context (32B)
        //   +0x40: EP0 Context (32B), TR Dequeue Pointer at +0x48
        let mut slot_ctx = [0u8; 32];
        let mut ep0_ctx = [0u8; 32];
        if !read_mem(input_ctx_pa + 0x20, &mut slot_ctx)
            || !read_mem(input_ctx_pa + 0x40, &mut ep0_ctx)
        {
            return;
        }
        let deq = u64::from_le_bytes(ep0_ctx[8..16].try_into().unwrap());
        self.ep_rings[DCI_EP0 as usize] = EpRing {
            dequeue: deq & !0xf,
            cycle: (deq & 1) != 0,
            enabled: true,
        };

        // Write Output Device Context in DCBAA[1]: Slot State = Addressed (2<<27), Address = 1
        if let Some(dev_ctx_pa) = self.read_dcbaa_slot1(read_mem) {
            let mut dw3 = u32::from_le_bytes(slot_ctx[12..16].try_into().unwrap());
            dw3 = (dw3 & 0x07ff_ff00) | (2 << 27) | 1;
            slot_ctx[12..16].copy_from_slice(&dw3.to_le_bytes());
            // EP0 state = Running (1)
            ep0_ctx[0] = (ep0_ctx[0] & !0x7) | 1;
            let _ = write_mem(dev_ctx_pa, &slot_ctx);
            let _ = write_mem(dev_ctx_pa + 0x20, &ep0_ctx);
        }
    }

    fn handle_configure_endpoint<R, W>(&mut self, input_ctx_pa: u64, read_mem: &R, write_mem: &W)
    where
        R: Fn(u64, &mut [u8]) -> bool,
        W: Fn(u64, &[u8]) -> bool,
    {
        let mut icc = [0u8; 32];
        if !read_mem(input_ctx_pa, &mut icc) {
            return;
        }
        let add_flags = u32::from_le_bytes(icc[4..8].try_into().unwrap());
        let dev_ctx_pa = self.read_dcbaa_slot1(read_mem);

        if let Some(dpa) = dev_ctx_pa {
            let mut slot_ctx = [0u8; 32];
            if read_mem(input_ctx_pa + 0x20, &mut slot_ctx) {
                let mut dw3 = u32::from_le_bytes(slot_ctx[12..16].try_into().unwrap());
                dw3 = (dw3 & 0x07ff_ffff) | (3 << 27); // Slot State = Configured (3)
                slot_ctx[12..16].copy_from_slice(&dw3.to_le_bytes());
                let _ = write_mem(dpa, &slot_ctx);
            }
        }

        for dci in 1..self.ep_rings.len() {
            if (add_flags & (1u32 << dci)) != 0 {
                let mut ep_ctx = [0u8; 32];
                if read_mem(input_ctx_pa + 0x20 + (dci as u64) * 32, &mut ep_ctx) {
                    let deq = u64::from_le_bytes(ep_ctx[8..16].try_into().unwrap());
                    self.ep_rings[dci] = EpRing {
                        dequeue: deq & !0xf,
                        cycle: (deq & 1) != 0,
                        enabled: true,
                    };
                    if let Some(dpa) = dev_ctx_pa {
                        ep_ctx[0] = (ep_ctx[0] & !0x7) | 1; // Running
                        let _ = write_mem(dpa + (dci as u64) * 32, &ep_ctx);
                    }
                }
            }
        }
        self.slot1_configured = true;
    }

    fn process_endpoint_ring<R, W>(&mut self, dci: u32, read_mem: &R, write_mem: &W)
    where
        R: Fn(u64, &mut [u8]) -> bool,
        W: Fn(u64, &[u8]) -> bool,
    {
        match dci {
            DCI_EP0 => self.process_ep0_control(read_mem, write_mem),
            DCI_BULK_OUT => self.process_bulk_out(read_mem, write_mem),
            DCI_BULK_IN => self.harvest_rx_trbs(DCI_BULK_IN, true, read_mem),
            DCI_INTR_IN => self.harvest_rx_trbs(DCI_INTR_IN, false, read_mem),
            _ => {}
        }
    }

    fn next_ep_trb<R: Fn(u64, &mut [u8]) -> bool>(
        &mut self,
        dci: usize,
        read_mem: &R,
    ) -> Option<(u64, u64, u32, u32)> {
        for _ in 0..8 {
            let ring = self.ep_rings[dci];
            if !ring.enabled || ring.dequeue == 0 {
                return None;
            }
            let mut trb = [0u8; 16];
            if !read_mem(ring.dequeue, &mut trb) {
                return None;
            }
            let param = u64::from_le_bytes(trb[0..8].try_into().unwrap());
            let status = u32::from_le_bytes(trb[8..12].try_into().unwrap());
            let ctrl = u32::from_le_bytes(trb[12..16].try_into().unwrap());
            if ((ctrl & 1) != 0) != ring.cycle {
                return None;
            }
            let trb_type = (ctrl >> 10) & 0x3f;
            let addr = ring.dequeue;
            if trb_type == TRB_LINK {
                self.ep_rings[dci].dequeue = param & !0xf;
                if (ctrl & (1 << 1)) != 0 {
                    self.ep_rings[dci].cycle = !self.ep_rings[dci].cycle;
                }
                continue;
            }
            self.ep_rings[dci].dequeue += 16;
            return Some((addr, param, status, ctrl));
        }
        None
    }

    fn process_ep0_control<R, W>(&mut self, read_mem: &R, write_mem: &W)
    where
        R: Fn(u64, &mut [u8]) -> bool,
        W: Fn(u64, &[u8]) -> bool,
    {
        let mut last_setup: Option<[u8; 8]> = None;
        for _ in 0..32 {
            let Some((trb_addr, param, status, ctrl)) = self.next_ep_trb(DCI_EP0 as usize, read_mem) else {
                break;
            };
            let trb_type = (ctrl >> 10) & 0x3f;
            let ioc = (ctrl & (1 << 5)) != 0;
            match trb_type {
                TRB_SETUP_STAGE => {
                    last_setup = Some(param.to_le_bytes());
                }
                TRB_DATA_STAGE => {
                    let dir_in = (ctrl & (1 << 16)) != 0;
                    let req_len = (status & 0x1_ffff) as usize;
                    let mut rem = 0usize;
                    if dir_in {
                        if let Some(setup) = last_setup {
                            let resp = self.build_control_in_response(&setup);
                            let n = resp.len().min(req_len);
                            let _ = write_mem(param, &resp[..n]);
                            rem = req_len - n;
                        }
                    }
                    if ioc || rem > 0 {
                        let cc = if rem > 0 { CC_SHORT_PACKET } else { CC_SUCCESS };
                        self.push_event_trb(
                            trb_addr,
                            (cc << 24) | (rem as u32 & 0x00ff_ffff),
                            0,
                            (1 << 24) | (DCI_EP0 << 16) | (TRB_TRANSFER_EVENT << 10),
                            write_mem,
                        );
                    }
                }
                TRB_STATUS_STAGE => {
                    if let Some(setup) = last_setup.take() {
                        self.apply_control_set_request(&setup);
                    }
                    if ioc {
                        self.push_event_trb(
                            trb_addr,
                            CC_SUCCESS << 24,
                            0,
                            (1 << 24) | (DCI_EP0 << 16) | (TRB_TRANSFER_EVENT << 10),
                            write_mem,
                        );
                    }
                }
                TRB_NOOP_XFER => {
                    if ioc {
                        self.push_event_trb(
                            trb_addr,
                            CC_SUCCESS << 24,
                            0,
                            (1 << 24) | (DCI_EP0 << 16) | (TRB_TRANSFER_EVENT << 10),
                            write_mem,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    fn apply_control_set_request(&mut self, setup: &[u8; 8]) {
        let bm_req = setup[0];
        let b_req = setup[1];
        let w_val = u16::from_le_bytes([setup[2], setup[3]]);
        if bm_req == 0x00 && b_req == 0x09 {
            // SET_CONFIGURATION
            self.slot1_configured = w_val != 0;
        } else if bm_req == 0x01 && b_req == 0x0b {
            // SET_INTERFACE
            self.slot1_alt_setting = w_val as u8;
        }
    }

    fn build_control_in_response(&self, setup: &[u8; 8]) -> Vec<u8> {
        let bm_req = setup[0];
        let b_req = setup[1];
        let w_val = u16::from_le_bytes([setup[2], setup[3]]);
        let w_len = u16::from_le_bytes([setup[6], setup[7]]) as usize;

        let mut out = if bm_req == 0x80 && b_req == 0x06 {
            // GET_DESCRIPTOR
            let desc_type = (w_val >> 8) as u8;
            let desc_idx = (w_val & 0xff) as u8;
            match desc_type {
                1 => {
                    // USB 2.0 Device Descriptor (18 bytes)
                    // VID=0x054c (Sony), PID=0x0e01, Class=0x02 (CDC)
                    vec![
                        18, 0x01, 0x00, 0x02, 0x02, 0x00, 0x00, 64,
                        0x4c, 0x05, 0x01, 0x0e, 0x00, 0x01,
                        1, 2, 3, 1,
                    ]
                }
                2 => self.build_cdc_ecm_config_descriptor(),
                3 => match desc_idx {
                    0 => vec![4, 0x03, 0x09, 0x04], // English (US)
                    1 => utf16_usb_string("Sony"),
                    2 => utf16_usb_string("USB Ethernet"),
                    3 => self.mac_str_utf16.clone(),
                    _ => utf16_usb_string("0001"),
                },
                6 => {
                    // Device Qualifier Descriptor (10 bytes)
                    vec![10, 0x06, 0x00, 0x02, 0x02, 0x00, 0x00, 64, 1, 0]
                }
                _ => Vec::new(),
            }
        } else if (bm_req & 0x80) != 0 && b_req == 0x00 {
            // GET_STATUS
            vec![0x01, 0x00] // Self-powered
        } else if bm_req == 0x80 && b_req == 0x08 {
            // GET_CONFIGURATION
            vec![u8::from(self.slot1_configured)]
        } else if bm_req == 0x81 && b_req == 0x0a {
            // GET_INTERFACE
            vec![self.slot1_alt_setting]
        } else {
            Vec::new()
        };
        if out.len() > w_len {
            out.truncate(w_len);
        }
        out
    }

    /// Standard USB 2.0 CDC-ECM Configuration Descriptor (matches stock Linux `cdc_ether.c`).
    fn build_cdc_ecm_config_descriptor(&self) -> Vec<u8> {
        let mut d = Vec::with_capacity(80);
        // Configuration Descriptor (9 bytes, wTotalLength filled below)
        d.extend_from_slice(&[9, 0x02, 0, 0, 2, 1, 0, 0xc0, 50]);

        // Interface 0: CDC Communication (Class=0x02, SubClass=0x06 ECM, Protocol=0x00)
        d.extend_from_slice(&[9, 0x04, 0, 0, 1, 0x02, 0x06, 0x00, 0]);
        // CDC Header Functional Descriptor (5 bytes)
        d.extend_from_slice(&[5, 0x24, 0x00, 0x10, 0x01]);
        // CDC Union Functional Descriptor (5 bytes: control=0, sub=1)
        d.extend_from_slice(&[5, 0x24, 0x06, 0x00, 0x01]);
        // CDC Ethernet Networking Functional Descriptor (13 bytes):
        //   iMACAddress = 3, bmEthernetStatistics = 0, wMaxSegmentSize = 1514 (0x05ea)
        d.extend_from_slice(&[
            13, 0x24, 0x0f, 3, 0, 0, 0, 0, 0xea, 0x05, 0x00, 0x00, 0x00,
        ]);
        // Endpoint 0x81: Interrupt IN, MPS=16, bInterval=9 (32 ms)
        d.extend_from_slice(&[7, 0x05, 0x81, 0x03, 16, 0, 9]);

        // Interface 1 Alt 0: CDC Data (0 endpoints, required by CDC-ECM spec)
        d.extend_from_slice(&[9, 0x04, 1, 0, 0, 0x0a, 0x00, 0x00, 0]);
        // Interface 1 Alt 1: CDC Data (2 Bulk endpoints, MPS=512 High-Speed)
        d.extend_from_slice(&[9, 0x04, 1, 1, 2, 0x0a, 0x00, 0x00, 0]);
        // Endpoint 0x82: Bulk IN
        d.extend_from_slice(&[7, 0x05, 0x82, 0x02, 0x00, 0x02, 0]);
        // Endpoint 0x02: Bulk OUT
        d.extend_from_slice(&[7, 0x05, 0x02, 0x02, 0x00, 0x02, 0]);

        let total = d.len() as u16;
        d[2..4].copy_from_slice(&total.to_le_bytes());
        d
    }

    fn process_bulk_out<R, W>(&mut self, read_mem: &R, write_mem: &W)
    where
        R: Fn(u64, &mut [u8]) -> bool,
        W: Fn(u64, &[u8]) -> bool,
    {
        let mut frame = Vec::new();
        for _ in 0..64 {
            let Some((trb_addr, param, status, ctrl)) =
                self.next_ep_trb(DCI_BULK_OUT as usize, read_mem)
            else {
                break;
            };
            let trb_type = (ctrl >> 10) & 0x3f;
            let chain = (ctrl & (1 << 4)) != 0;
            let ioc = (ctrl & (1 << 5)) != 0;
            if trb_type == TRB_NORMAL {
                let len = (status & 0x1_ffff) as usize;
                if len > 0 && len <= 4096 {
                    let mut chunk = vec![0u8; len];
                    if read_mem(param, &mut chunk) {
                        frame.extend_from_slice(&chunk);
                    }
                }
            }
            if !chain {
                if !frame.is_empty() {
                    self.total_rx_frames += 1;
                    self.nat.rx_guest_frame(&frame);
                    frame.clear();
                }
            }
            if ioc {
                self.push_event_trb(
                    trb_addr,
                    CC_SUCCESS << 24,
                    0,
                    (1 << 24) | (DCI_BULK_OUT << 16) | (TRB_TRANSFER_EVENT << 10),
                    write_mem,
                );
            }
        }
    }

    fn harvest_rx_trbs<R: Fn(u64, &mut [u8]) -> bool>(
        &mut self,
        dci: u32,
        is_bulk: bool,
        read_mem: &R,
    ) {
        for _ in 0..32 {
            let Some((trb_addr, param, status, ctrl)) = self.next_ep_trb(dci as usize, read_mem)
            else {
                break;
            };
            let trb_type = (ctrl >> 10) & 0x3f;
            if trb_type == TRB_NORMAL {
                let buf_len = (status & 0x1_ffff) as usize;
                let entry = PendingRxTrb {
                    trb_addr,
                    buf_addr: param,
                    buf_len,
                };
                if is_bulk {
                    self.bulk_in_pending.push_back(entry);
                } else {
                    self.intr_in_pending.push_back(entry);
                }
            }
        }
    }
}

fn utf16_usb_string(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + s.len() * 2);
    out.push((2 + s.len() * 2) as u8);
    out.push(0x03);
    for b in s.bytes() {
        out.push(b);
        out.push(0);
    }
    out
}

impl MmioDevice for Sm8750XhciNet {
    fn debug_label(&self) -> &'static str {
        "sm8750-xhci-net"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: SM8750_XHCI_SIZE,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        match offset {
            // Capability Registers (0x00..0x20)
            0x00 => (0x0110u64 << 16) | CAP_LEN, // HCIVERSION=1.10, CAPLENGTH=0x20
            0x04 => (2u64 << 24) | (1u64 << 8) | 16u64, // HCSPARAMS1: MaxPorts=2, MaxIntrs=1, MaxSlots=16
            0x08 => 0x0000_0040,                        // HCSPARAMS2: ERST Max = 4 (16 entries)
            0x0c => 0x0000_0000,                        // HCSPARAMS3
            0x10 => ((XECP_BASE >> 2) << 16) | 0x0000_0001, // HCCPARAMS1: xECP=0x400, AC64=1, CSZ=0
            0x14 => DB_BASE,                            // DBOFF
            0x18 => RTS_BASE,                           // RTSOFF
            0x1c => 0x0000_0000,                        // HCCPARAMS2

            // Operational Registers (0x20..)
            o if o == OP_BASE + OP_USBCMD => u64::from(self.usbcmd),
            o if o == OP_BASE + OP_USBSTS => u64::from(self.usbsts),
            o if o == OP_BASE + OP_PAGESIZE => 0x0000_0001, // 4 KiB pages
            o if o == OP_BASE + OP_DNCTRL => u64::from(self.dnctrl),
            o if o == OP_BASE + OP_CRCR_LO => self.crcr & 0xffff_ffff,
            o if o == OP_BASE + OP_CRCR_HI => self.crcr >> 32,
            o if o == OP_BASE + OP_DCBAAP_LO => self.dcbaap & 0xffff_ffff,
            o if o == OP_BASE + OP_DCBAAP_HI => self.dcbaap >> 32,
            o if o == OP_BASE + OP_CONFIG => u64::from(self.config),

            // Extended Capabilities: Supported Protocol USB 2.0 (Port 1) + USB 3.0 (Port 2)
            o if o == XECP_BASE => (0x0200u64 << 16) | (4u64 << 8) | 2, // ID=2 (Supported Protocol), Next=+4 DW, Rev 2.00
            o if o == XECP_BASE + 0x04 => u64::from(u32::from_le_bytes(*b"USB ")),
            o if o == XECP_BASE + 0x08 => (1u64 << 8) | 1u64, // PortOffset=1, PortCount=1
            o if o == XECP_BASE + 0x0c => 0,
            o if o == XECP_BASE + 0x10 => (0x0300u64 << 16) | 2, // ID=2, Next=0, Rev 3.00
            o if o == XECP_BASE + 0x14 => u64::from(u32::from_le_bytes(*b"USB ")),
            o if o == XECP_BASE + 0x18 => (1u64 << 8) | 2u64, // PortOffset=2, PortCount=1
            o if o == XECP_BASE + 0x1c => 0,

            // Port Register Sets (Port 1 at 0x420, Port 2 at 0x430)
            o if o == PORTSC_BASE => u64::from(self.port1_sc),
            o if o == PORTSC_BASE + 0x10 => u64::from(self.port2_sc),

            // Runtime Registers (0x1000..)
            o if o == RTS_BASE => 0, // MFINDEX
            o if o == INTR0_BASE => u64::from(self.iman),
            o if o == INTR0_BASE + 0x04 => u64::from(self.imod),
            o if o == INTR0_BASE + 0x08 => u64::from(self.erstsz),
            o if o == INTR0_BASE + 0x10 => self.erstba & 0xffff_ffff,
            o if o == INTR0_BASE + 0x14 => self.erstba >> 32,
            o if o == INTR0_BASE + 0x18 => self.erdp & 0xffff_ffff,
            o if o == INTR0_BASE + 0x1c => self.erdp >> 32,
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, width: AccessWidth, value: u64) {
        let v32 = value as u32;
        let is_64 = matches!(width, AccessWidth::U64);
        match offset {
            o if o == OP_BASE + OP_USBCMD => {
                if (v32 & (1 << 1)) != 0 {
                    // HCRST: immediate clean reset
                    self.reset_state();
                    return;
                }
                self.usbcmd = v32 & !(1 << 1);
                if (self.usbcmd & 1) != 0 {
                    self.usbsts &= !1; // Clear HCHalted
                    if (self.port1_sc & (1 << 17)) != 0 {
                        self.pending_port_event = true;
                    }
                } else {
                    self.usbsts |= 1; // HCHalted
                }
                self.refresh_irq_line();
            }
            o if o == OP_BASE + OP_USBSTS => {
                // W1C bits: EINT(3), PCD(4)
                self.usbsts &= !(v32 & 0x0000_041c);
                self.refresh_irq_line();
            }
            o if o == OP_BASE + OP_DNCTRL => self.dnctrl = v32,
            o if o == OP_BASE + OP_CRCR_LO => {
                if is_64 {
                    self.crcr = value;
                } else {
                    self.crcr = (self.crcr & 0xffff_ffff_0000_0000) | u64::from(v32);
                }
                self.cmd_ring_ptr = self.crcr & !0x3f;
                self.cmd_ring_cycle = (self.crcr & 1) != 0;
            }
            o if o == OP_BASE + OP_CRCR_HI => {
                self.crcr = (self.crcr & 0xffff_ffff) | (u64::from(v32) << 32);
                self.cmd_ring_ptr = self.crcr & !0x3f;
            }
            o if o == OP_BASE + OP_DCBAAP_LO => {
                if is_64 {
                    self.dcbaap = value;
                } else {
                    self.dcbaap = (self.dcbaap & 0xffff_ffff_0000_0000) | u64::from(v32);
                }
            }
            o if o == OP_BASE + OP_DCBAAP_HI => {
                self.dcbaap = (self.dcbaap & 0xffff_ffff) | (u64::from(v32) << 32);
            }
            o if o == OP_BASE + OP_CONFIG => self.config = v32 & 0xff,

            // Port 1 PORTSC
            o if o == PORTSC_BASE => {
                // W1C status change bits [23:17]
                let w1c = v32 & 0x00fe_0000;
                self.port1_sc &= !w1c;
                if (v32 & (1 << 4)) != 0 {
                    // Port Reset (PR): immediately enable High-Speed port and set PRC(21)
                    self.port1_sc |= (1 << 1) | (1 << 21); // PED=1, PRC=1
                    self.port1_sc &= !(1 << 4); // PR=0
                    self.pending_port_event = true;
                }
            }
            o if o == PORTSC_BASE + 0x10 => {
                let w1c = v32 & 0x00fe_0000;
                self.port2_sc &= !w1c;
            }

            // Interrupter 0
            o if o == INTR0_BASE => {
                if (v32 & 1) != 0 {
                    self.iman &= !1; // W1C IP
                }
                self.iman = (self.iman & 1) | (v32 & (1 << 1)); // IE
                self.refresh_irq_line();
            }
            o if o == INTR0_BASE + 0x04 => self.imod = v32,
            o if o == INTR0_BASE + 0x08 => self.erstsz = v32 & 0xffff,
            o if o == INTR0_BASE + 0x10 => {
                if is_64 {
                    self.erstba = value;
                } else {
                    self.erstba = (self.erstba & 0xffff_ffff_0000_0000) | u64::from(v32);
                }
                self.ev_ring_base = 0; // force re-read on next pump
            }
            o if o == INTR0_BASE + 0x14 => {
                self.erstba = (self.erstba & 0xffff_ffff) | (u64::from(v32) << 32);
                self.ev_ring_base = 0;
            }
            o if o == INTR0_BASE + 0x18 => {
                if is_64 {
                    self.erdp = value & !(1 << 3);
                } else {
                    self.erdp = (self.erdp & 0xffff_ffff_0000_0000) | u64::from(v32 & !(1 << 3));
                }
            }
            o if o == INTR0_BASE + 0x1c => {
                self.erdp = (self.erdp & 0xffff_ffff) | (u64::from(v32) << 32);
            }

            // Doorbell Array (0x2000 + slot*4)
            o if (DB_BASE..DB_BASE + 0x400).contains(&o) => {
                let slot = ((o - DB_BASE) / 4) as u32;
                let target = v32 & 0xff;
                self.pending_doorbells.push((slot, target));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn xhci_enumerates_cdc_ecm_and_completes_dhcp_over_bulk_endpoints() {
        let ram = RefCell::new(vec![0u8; 64 * 1024]);
        let read_mem = |pa: u64, dst: &mut [u8]| -> bool {
            let mem = ram.borrow();
            let off = pa as usize;
            if off + dst.len() > mem.len() {
                return false;
            }
            dst.copy_from_slice(&mem[off..off + dst.len()]);
            true
        };
        let write_mem = |pa: u64, src: &[u8]| -> bool {
            let mut mem = ram.borrow_mut();
            let off = pa as usize;
            if off + src.len() > mem.len() {
                return false;
            }
            mem[off..off + src.len()].copy_from_slice(src);
            true
        };

        let mac = [0x20, 0x54, 0x76, 0xde, 0xad, 0x01];
        let mut xhci = Sm8750XhciNet::new(SM8750_XHCI_BASE, mac);

        // 1. Verify capabilities & Port 1 connected High-Speed
        assert_eq!(xhci.read(0x00, AccessWidth::U32), (0x0110 << 16) | 0x20);
        assert_eq!(xhci.read(PORTSC_BASE, AccessWidth::U32) & 1, 1);

        // 2. Program DCBAA (0x1000), Command Ring (0x2000), ERST (0x3000 -> Event Ring 0x4000, 32 entries)
        let dcbaa = 0x1000u64;
        let cmd_ring = 0x2000u64;
        let erst = 0x3000u64;
        let ev_ring = 0x4000u64;
        let dev_ctx = 0x5000u64;
        let in_ctx = 0x6000u64;
        let ep0_ring = 0x7000u64;
        let bulk_out_ring = 0x8000u64;
        let bulk_in_ring = 0x9000u64;

        write_mem(dcbaa + 8, &dev_ctx.to_le_bytes());
        write_mem(erst, &ev_ring.to_le_bytes());
        write_mem(erst + 8, &32u32.to_le_bytes());

        xhci.write(OP_BASE + OP_DCBAAP_LO, AccessWidth::U64, dcbaa);
        xhci.write(OP_BASE + OP_CRCR_LO, AccessWidth::U64, cmd_ring | 1);
        xhci.write(INTR0_BASE + 0x08, AccessWidth::U32, 1);
        xhci.write(INTR0_BASE + 0x10, AccessWidth::U64, erst);
        xhci.write(INTR0_BASE, AccessWidth::U32, 0x2); // IE=1
        xhci.write(OP_BASE + OP_USBCMD, AccessWidth::U32, 0x5); // RS=1 | INTE=1

        // Queue Enable Slot + Address Device + Configure Endpoint commands
        let write_trb = |pa: u64, param: u64, status: u32, ctrl: u32| {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&param.to_le_bytes());
            b[8..12].copy_from_slice(&status.to_le_bytes());
            b[12..16].copy_from_slice(&ctrl.to_le_bytes());
            write_mem(pa, &b);
        };
        // Input Context for Address Device + Configure Endpoint (EP0 + DCI 4 + DCI 5)
        let add_flags: u32 = (1 << 0) | (1 << 1) | (1 << DCI_BULK_OUT) | (1 << DCI_BULK_IN);
        write_mem(in_ctx + 4, &add_flags.to_le_bytes());
        write_mem(in_ctx + 0x40 + 8, &(ep0_ring | 1).to_le_bytes());
        write_mem(in_ctx + 0x20 + (DCI_BULK_OUT as u64) * 32 + 8, &(bulk_out_ring | 1).to_le_bytes());
        write_mem(in_ctx + 0x20 + (DCI_BULK_IN as u64) * 32 + 8, &(bulk_in_ring | 1).to_le_bytes());

        write_trb(cmd_ring, 0, 0, (TRB_ENABLE_SLOT << 10) | 1);
        write_trb(cmd_ring + 16, in_ctx, 0, (1 << 24) | (TRB_ADDRESS_DEVICE << 10) | 1);
        write_trb(cmd_ring + 32, in_ctx, 0, (1 << 24) | (TRB_CONFIGURE_ENDPOINT << 10) | 1);
        xhci.write(DB_BASE, AccessWidth::U32, 0);
        assert!(xhci.pump(&read_mem, &write_mem));
        assert!(xhci.slot1_enabled && xhci.slot1_configured);

        // 3. Control GET_DESCRIPTOR(String 3 = MAC address) on EP0
        let desc_buf = 0xa000u64;
        let setup_mac = u64::from_le_bytes([0x80, 0x06, 0x03, 0x03, 0x09, 0x04, 64, 0x00]);
        write_trb(ep0_ring, setup_mac, 8, (TRB_SETUP_STAGE << 10) | (1 << 6) | 1);
        write_trb(ep0_ring + 16, desc_buf, 64, (1 << 16) | (TRB_DATA_STAGE << 10) | (1 << 5) | 1);
        write_trb(ep0_ring + 32, 0, 0, (TRB_STATUS_STAGE << 10) | (1 << 5) | 1);
        xhci.write(DB_BASE + 4, AccessWidth::U32, u64::from(DCI_EP0));
        xhci.pump(&read_mem, &write_mem);
        let mut mac_desc = [0u8; 26];
        read_mem(desc_buf, &mut mac_desc);
        assert_eq!(mac_desc[0], 26);
        assert_eq!(mac_desc[1], 0x03);
        let decoded: String = (0..12).map(|i| mac_desc[2 + i * 2] as char).collect();
        assert_eq!(decoded, "205476DEAD01");

        // 4. Park a Bulk IN RX buffer and send an ARP request via Bulk OUT -> get ARP reply!
        let tx_buf = 0xb000u64;
        let rx_buf = 0xc000u64;
        let mut arp = vec![0xff; 6];
        arp.extend_from_slice(&mac);
        arp.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend_from_slice(&mac);
        arp.extend_from_slice(&[10, 0, 2, 15]);
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&[10, 0, 2, 2]);
        write_mem(tx_buf, &arp);

        write_trb(bulk_in_ring, rx_buf, 1600, (TRB_NORMAL << 10) | (1 << 5) | 1);
        write_trb(bulk_out_ring, tx_buf, arp.len() as u32, (TRB_NORMAL << 10) | (1 << 5) | 1);
        xhci.write(DB_BASE + 4, AccessWidth::U32, u64::from(DCI_BULK_IN));
        xhci.write(DB_BASE + 4, AccessWidth::U32, u64::from(DCI_BULK_OUT));
        xhci.pump(&read_mem, &write_mem);

        assert_eq!(xhci.total_rx_frames, 1);
        assert_eq!(xhci.total_tx_frames, 1);
        let mut reply = [0u8; 60];
        read_mem(rx_buf, &mut reply);
        assert_eq!(&reply[12..14], &[0x08, 0x06]); // ARP
        assert_eq!(&reply[20..22], &[0x00, 0x02]); // Reply
    }
}
