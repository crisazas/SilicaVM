// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm SM8750 PCIe0 Root Complex (`qcom,pci-msm`) + WCN7851 (`peach_v2`,
//! PCI ID `17cb:110e`) Endpoint + MHI v1 / BHI hardware model.
//!
//! Enables stock unmodified guest `pci-msm-drv.ko`, `mhi.ko`, `qrtr-mhi.ko`,
//! `wlan_firmware_service.ko`, `cnss2.ko`, and `qca_cld3_peach_v2.ko` to
//! enumerate a native PCIe Wi-Fi 7 NIC (`wlan0`) with zero `virtio`.

use std::collections::{BTreeMap, VecDeque};

use core_bus::AccessWidth;

use crate::host_wifi::{HostWifiBridge, HostWifiBss, HostWifiSecurity};
use crate::net_nat::UserspaceNatGateway;
use crate::net_tap::HostTapBackend;

enum WlanNetBackend {
    Tap(HostTapBackend),
    Userspace(UserspaceNatGateway),
}

impl WlanNetBackend {
    fn from_env(wifi_mac: [u8; 6], traces: &mut Vec<String>) -> Self {
        if let Ok(dev) = std::env::var("SILICAVM_NET_TAP") {
            let dev = dev.trim();
            if !dev.is_empty() && dev != "0" && dev != "off" {
                match HostTapBackend::open(dev, wifi_mac) {
                    Ok(tap) => {
                        traces.push(format!(
                            "WLAN net backend: host Linux TAP '{}' (kernel NAT/MASQUERADE)",
                            tap.dev_name()
                        ));
                        return Self::Tap(tap);
                    }
                    Err(e) => {
                        traces.push(format!(
                            "WLAN net backend: failed to open TAP '{dev}' ({e}), falling back to userspace NAT"
                        ));
                    }
                }
            }
        }
        Self::Userspace(UserspaceNatGateway::new(wifi_mac))
    }

    fn rx_guest_frame(&mut self, frame: &[u8]) {
        match self {
            Self::Tap(tap) => tap.rx_guest_frame(frame),
            Self::Userspace(nat) => nat.rx_guest_frame(frame),
        }
    }

    fn poll_tx_frames(&mut self) -> Vec<Vec<u8>> {
        match self {
            Self::Tap(tap) => tap.poll_tx_frames(),
            Self::Userspace(nat) => nat.poll_tx_frames(),
        }
    }

    fn stats_tag(&self) -> String {
        match self {
            Self::Tap(tap) => format!(
                "tap={} tx={} rx={} tso={}",
                tap.dev_name(),
                tap.tx_frames(),
                tap.rx_frames(),
                tap.tso_segments()
            ),
            Self::Userspace(nat) => format!(
                "tcp={} udp={}",
                nat.active_tcp_count(),
                nat.active_udp_count()
            ),
        }
    }
}

/// Stock SM8750 PCIe0 MMIO windows (matches `/soc/pcie@1c00000` in stock Xperia DT).
pub const SM8750_PCIE0_PARF_BASE: u64 = 0x01c0_0000;
pub const SM8750_PCIE0_PARF_SIZE: u64 = 0x3000;

pub const SM8750_PCIE0_PHY_BASE: u64 = 0x01c0_6000;
pub const SM8750_PCIE0_PHY_SIZE: u64 = 0x2000;

pub const SM8750_PCIE0_CRM_BASE: u64 = 0x01d0_1000;
pub const SM8750_PCIE0_CRM_SIZE: u64 = 0x5000;

pub const SM8750_PCIE0_SM_BASE: u64 = 0x01d0_7000;
pub const SM8750_PCIE0_SM_SIZE: u64 = 0x7000;

/// Covers both `dm_core` (`0x3000_0000..0x3000_0f1d`) and `elbi` (`0x3000_0f20..0x3000_0fc8`).
/// Placed inside Gunyah's low VMMIO trap window (`< 0x4000_0000`, below GICv3).
pub const SM8750_PCIE0_DMCORE_BASE: u64 = 0x3000_0000;
pub const SM8750_PCIE0_DMCORE_SIZE: u64 = 0x1000;

pub const SM8750_PCIE0_IATU_BASE: u64 = 0x3000_1000;
pub const SM8750_PCIE0_IATU_SIZE: u64 = 0x1000;

pub const SM8750_PCIE0_CONF_BASE: u64 = 0x3010_0000;
pub const SM8750_PCIE0_CONF_SIZE: u64 = 0x10_0000;

/// WCN7851 Endpoint 64-bit BAR0 (2 MiB aligned inside the PCIe0 MEM window `0x3030_0000..0x3400_0000`).
pub const SM8750_PCIE0_BAR0_BASE: u64 = 0x3040_0000;
pub const SM8750_PCIE0_BAR0_SIZE: u64 = 0x20_0000;

/// Stock `qcom,pcie0_msi` doorbell GPA (programmed by `msm_msi_irq_compose_msi_msg`).
pub const SM8750_PCIE0_MSI_DOORBELL_ADDR: u64 = 0x1711_0040;

/// Number of edge-triggered MSI vectors exposed by GICv3 MBI & WCN7851 MSI cap.
pub const SM8750_PCIE0_MSI_VECTORS: usize = 32;

/// PCI Vendor / Device IDs.
pub const PCI_VENDOR_QCOM: u16 = 0x17cb;
pub const PCI_DEVICE_SM8750_RC: u16 = 0x0113;
pub const PCI_DEVICE_WCN7851_PEACH: u16 = 0x110e;

// PARF register offsets (qcom,pci-msm)
const PARF_PM_STTS: u64 = 0x0024;
const PARF_LTSSM: u64 = 0x01b0;
const PARF_DEVICE_TYPE: u64 = 0x1000;

// ELBI offsets relative to dm_core base (0x4000_0000)
const ELBI_BASE_OFF: u64 = 0x0f20;
const ELBI_SYS_STTS_OFF: u64 = ELBI_BASE_OFF + 0x08;

// DWC iATU register offsets (viewport-less unrolled v4.80+ layout)
const IATU_LWR_TARGET_ADDR: u64 = 0x14;

// WCN7851 BAR0 MHI / BHI / BHIE offsets (WCN7851 `mhi_ctrl->regs` starts at BAR0 + 0x0)
const MHI_REG_BASE: u64 = 0x0000;
const MHI_BHI_OFFSET_REG: u64 = MHI_REG_BASE + 0x0028;
const MHI_BHIE_OFFSET_REG: u64 = MHI_REG_BASE + 0x002c;
const MHI_CTRL_REG: u64 = MHI_REG_BASE + 0x0038;
const MHI_STATUS_REG: u64 = MHI_REG_BASE + 0x0048;
const MHI_CCABAP_LO: u64 = MHI_REG_BASE + 0x0058;
const MHI_CCABAP_HI: u64 = MHI_REG_BASE + 0x005c;
const MHI_ECABAP_LO: u64 = MHI_REG_BASE + 0x0060;
const MHI_ECABAP_HI: u64 = MHI_REG_BASE + 0x0064;
const MHI_CRCBAP_LO: u64 = MHI_REG_BASE + 0x0068;
const MHI_CRCBAP_HI: u64 = MHI_REG_BASE + 0x006c;
const MHI_CRDB_LO: u64 = MHI_REG_BASE + 0x0070;
const MHI_CRDB_HI: u64 = MHI_REG_BASE + 0x0074;

const BHI_REG_BASE: u64 = 0x0100;
const BHI_EXECENV_REG: u64 = BHI_REG_BASE + 0x0028;
const BHIE_REG_BASE: u64 = 0x0300;
/// WCN7851 TCSR_SOC_HW_VERSION register read by `cnss_pci_probe` (non-overlapping with BHI/BHIE).
const WCN7851_SOC_HW_VER_REG: u64 = 0x0224;
/// 128 channels * 8 B = 0x400 B (`0x0800..0x0bff`), followed by Event Ring DBs at `0x0c00`.
const MHI_CHDB_OFFSET: u32 = 0x0800;
const MHI_ERDB_OFFSET: u32 = 0x0c00;

// MHI states / execution environments / packet types
const MHI_STATE_RESET: u32 = 0;
const MHI_STATE_READY: u32 = 1;
const MHI_STATE_M0: u32 = 2;
const MHI_EE_AMSS: u32 = 2; // 0=PBL, 1=SBL, 2=AMSS (Mission Mode), 3=RDDM

const MHI_CMD_RESET_CHAN: u32 = 0x10;
const MHI_CMD_STOP_CHAN: u32 = 0x11;
const MHI_CMD_START_CHAN: u32 = 0x12;

const MHI_PKT_TYPE_STATE_CHANGE_EVENT: u32 = 0x20;
const MHI_PKT_TYPE_CMD_COMPLETE_EVENT: u32 = 0x21;
const MHI_PKT_TYPE_TX_EVENT: u32 = 0x22;
const MHI_PKT_TYPE_EE_EVENT: u32 = 0x40;
const MHI_EV_CC_SUCCESS: u32 = 1;
const MHI_EV_CC_EOT: u32 = 2;

// MHI IPCR (QRTR-MHI) channel IDs for WCN7851 (channels 0..31 -> 0x0800..0x08ff)
const MHI_CH_IPCR_OUT: u32 = 20;
const MHI_CH_IPCR_IN: u32 = 21;
/// WCN7851 BAR0 Shadow Register V2 base (`0x08fc + idx * 4`, 40 entries, configured via QMI WLAN_CFG TLV 0x17).
const HAL_SHADOW_V2_BASE: u64 = 0x08fc;
const HAL_SHADOW_V2_COUNT: u64 = 40;
const CE_REG_BASE: u32 = 0x01b8_0000;
const CE_REG_END: u32 = 0x01b9_0000;

// Peach v2 DP SRNG MMIO ranges (verified from `hw_srng_table_peach` in `qca_cld3_peach_v2.ko`):
//   TCL_DATA[0..5]   cfg = 0x00a4_4918 + idx*0x78, db = 0x00a4_6000 + idx*0x8 (SRC, 8 dw/entry)
//   WBM2SW[0..8]     cfg = 0x00a3_4e08 + idx*0x78, db = 0x00a3_70c8 + idx*0x8 (DST, 8 dw/entry)
//   REO2SW[0..8]     cfg = 0x00a3_8500 + idx*0x78, db = 0x00a3_b048 + idx*0x8 (DST, 8 dw/entry)
const DP_TCL_CFG_BASE: u32 = 0x00a4_4918;
const DP_TCL_DB_BASE: u32 = 0x00a4_6000;
const DP_WBM2SW_CFG_BASE: u32 = 0x00a3_4e08;
const DP_WBM2SW_DB_BASE: u32 = 0x00a3_70c8;
const DP_REO2SW_CFG_BASE: u32 = 0x00a3_8500;
const DP_REO2SW_DB_BASE: u32 = 0x00a3_b048;
const DP_SRNG_CFG_STRIDE: u32 = 0x78;
const DP_SRNG_DB_STRIDE: u32 = 0x08;
/// Peach v2 `rx_pkt_tlv_size` (`hal_rx_get_tlv_size_generic_be` -> `0x78` = 120 bytes before Ethernet payload).
const PEACH_RX_PKT_TLV_SIZE: usize = 120;

// HTC message IDs (Qualcomm HTC v2)
const HTC_MSG_READY_ID: u16 = 1;
const HTC_MSG_CONNECT_SERVICE_ID: u16 = 2;
const HTC_MSG_CONNECT_SERVICE_RESPONSE_ID: u16 = 3;
const HTC_MSG_SETUP_COMPLETE_ID: u16 = 4;
const HTC_MSG_SETUP_COMPLETE_EX_ID: u16 = 5;
const HTC_MSG_SEND_SUSPEND_COMPLETE: u16 = 6;
const HTC_MSG_WAKEUP_FROM_SUSPEND_ID: u16 = 8;
const WMI_CONTROL_SVC: u16 = 0x0100;
const HTT_DATA_MSG_SVC: u16 = 0x0300;

// WMI TLV Event & Command IDs (verified from `wmi_tlv_attach` / `evt_attr_list` in `qca_cld3_peach_v2.ko`)
const WMI_INIT_CMDID: u32 = 0x0000_0001;
const WMI_SERVICE_READY_EVENTID: u32 = 0x0000_0001;
const WMI_READY_EVENTID: u32 = 0x0000_0002;
const WMI_SERVICE_READY_EXT_EVENTID: u32 = 0x0000_4009;
const WMI_SERVICE_AVAILABLE_EVENTID: u32 = 0x0000_0003;
const WMI_PDEV_SET_PARAM_CMDID: u32 = 0x0000_1001;
const WMI_PDEV_SET_REGDOMAIN_CMDID: u32 = 0x0000_1003;
const WMI_VDEV_CREATE_CMDID: u32 = 0x0000_5001;
const WMI_VDEV_DELETE_CMDID: u32 = 0x0000_5002;
const WMI_VDEV_START_REQUEST_CMDID: u32 = 0x0000_5003;
const WMI_VDEV_UP_CMDID: u32 = 0x0000_5005;
const WMI_VDEV_STOP_CMDID: u32 = 0x0000_5006;
const WMI_VDEV_DOWN_CMDID: u32 = 0x0000_5007;
const WMI_VDEV_SET_PARAM_CMDID: u32 = 0x0000_5008;
const WMI_VDEV_INSTALL_KEY_CMDID: u32 = 0x0000_5009;
const WMI_VDEV_START_RESP_EVENTID: u32 = 0x0000_5001;
const WMI_VDEV_STOPPED_EVENTID: u32 = 0x0000_5002;
const WMI_VDEV_INSTALL_KEY_COMPLETE_EVENTID: u32 = 0x0000_5003;
const WMI_VDEV_DELETE_RESP_EVENTID: u32 = 0x0000_5006;
const WMI_START_SCAN_CMDID: u32 = 0x0000_3001;
const WMI_STOP_SCAN_CMDID: u32 = 0x0000_3002;
const WMI_SCAN_EVENTID: u32 = 0x0000_3001;
const WMI_MGMT_RX_EVENTID: u32 = 0x0000_7001;
const WMI_REG_CHAN_LIST_CC_EVENTID: u32 = 0x0003_a001;
const WMI_PEER_CREATE_CMDID: u32 = 0x0000_6001;
const WMI_PEER_DELETE_CMDID: u32 = 0x0000_6002;
const WMI_PEER_ASSOC_CMDID: u32 = 0x0000_6005;
const WMI_PEER_DELETE_RESP_EVENTID: u32 = 0x0000_6007;
const WMI_MGMT_TX_SEND_CMDID: u32 = 0x0000_7008;
const WMI_MGMT_TX_COMPLETION_EVENTID: u32 = 0x0000_7006;
const WMI_REQUEST_LINK_STATS_CMDID: u32 = 0x0001_6004;
const WMI_IFACE_LINK_STATS_EVENTID: u32 = 0x0001_6002;
const WMI_PEER_LINK_STATS_EVENTID: u32 = 0x0001_6003;
const WMI_RADIO_LINK_STATS_EVENTID: u32 = 0x0001_6004;
const WMI_PDEV_SUSPEND_CMDID: u32 = 0x0001_1001;
const WMI_PDEV_RESUME_CMDID: u32 = 0x0001_1002;
const WMI_PDEV_RESUME_EVENTID: u32 = 0x0001_1001;
const WMI_WOW_WAKEUP_HOST_EVENTID: u32 = 0x0001_3001;
const WMI_WOW_ENABLE_CMDID: u32 = 0x0001_3004;
const WMI_WOW_HOSTWAKEUP_FROM_SLEEP_CMDID: u32 = 0x0001_3005;

// Host WMI ABI version expected by stock Xperia 1 VII `qca_cld3_peach_v2.ko` (`init_cmd_send_tlv`)
const PEACH_WMI_ABI_VER0: u32 = 0x0100_0000;
const PEACH_WMI_ABI_VER1: u32 = 0x0000_0618;
const PEACH_WMI_ABI_NS0: u32 = 0x5f41_4351; // "QCA_"
const PEACH_WMI_ABI_NS1: u32 = 0x0000_4c4d; // "ML"
const PEACH_WMI_ABI_NS2: u32 = 0;
const PEACH_WMI_ABI_NS3: u32 = 0;

#[derive(Debug, Clone, Default)]
struct DpSrngState {
    base_lo: u32,
    base_hi: u32,
    size_dw: u32,
    entry_size_dw: u32,
    shadow_ptr_lo: u32,
    shadow_ptr_hi: u32,
    msi_data: u32,
    enabled: bool,
    hp_dw: u32,
    tp_dw: u32,
}

impl DpSrngState {
    fn base_gpa(&self) -> u64 {
        u64::from(self.base_lo) | (u64::from(self.base_hi & 0xff) << 32)
    }
    fn shadow_gpa(&self) -> u64 {
        u64::from(self.shadow_ptr_lo) | (u64::from(self.shadow_ptr_hi & 0xff) << 32)
    }
}

#[derive(Debug, Clone, Default)]
struct CeSrngState {
    // Primary ring (SRC for Host->Target CEs, DST for Target->Host CEs)
    base_lo: u32,
    base_hi: u32,
    size_dw: u32,
    entry_size_dw: u32,
    tp_addr_lo: u32,
    tp_addr_hi: u32,
    msi_data: u32,
    enabled: bool,
    hp_dw: u32,
    tp_dw: u32,
    // Secondary STATUS ring (present only on RX Target->Host CEs)
    st_base_lo: u32,
    st_base_hi: u32,
    st_size_dw: u32,
    st_hp_addr_lo: u32,
    st_hp_addr_hi: u32,
    st_msi_data: u32,
    st_enabled: bool,
    st_hp_dw: u32,
    st_tp_dw: u32,
    pending_rx: VecDeque<Vec<u8>>,
}

impl CeSrngState {
    fn is_rx(&self) -> bool {
        self.st_enabled || self.entry_size_dw == 2
    }
    fn base_gpa(&self) -> u64 {
        u64::from(self.base_lo) | (u64::from(self.base_hi & 0xff) << 32)
    }
    fn tp_shadow_gpa(&self) -> u64 {
        u64::from(self.tp_addr_lo) | (u64::from(self.tp_addr_hi & 0xff) << 32)
    }
    fn st_base_gpa(&self) -> u64 {
        u64::from(self.st_base_lo) | (u64::from(self.st_base_hi & 0xff) << 32)
    }
    fn st_hp_shadow_gpa(&self) -> u64 {
        u64::from(self.st_hp_addr_lo) | (u64::from(self.st_hp_addr_hi & 0xff) << 32)
    }
}

// QRTR v1 constants (matching Linux net/qrtr)
const QRTR_PROTO_VER_1: u32 = 1;
const QRTR_TYPE_DATA: u32 = 1;
const QRTR_TYPE_HELLO: u32 = 2;
const QRTR_TYPE_NEW_SERVER: u32 = 4;
const QRTR_TYPE_RESUME_TX: u32 = 7;
const QRTR_NODE_WCN: u32 = 7;
const QRTR_PORT_CTRL: u32 = 0xffff_fffe;
const QRTR_PORT_WLFW: u32 = 1;
const QMI_SVC_WLFW: u32 = 0x45; // 69 (WLFW_SERVICE_ID_V01)
const QMI_WLFW_VER_INST: u32 = (1 << 8) | 1; // version=1, instance=1

/// Packed size of `mhi_chan_ctxt`, `mhi_event_ctxt`, and `mhi_cmd_ctxt` in Linux MHI v1 (`0x2c`).
const MHI_CTXT_STRIDE: u64 = 44;

#[derive(Debug, Clone, Default)]
struct MhiRing {
    rbase: u64,
    rlen: u64,
    rp: u64,
    wp: u64,
    erindex: u32,
    msivec: u32,
    running: bool,
}

impl MhiRing {
    fn advance(&self, ptr: u64) -> u64 {
        if self.rlen == 0 {
            return ptr;
        }
        let next = ptr.wrapping_add(16);
        if next >= self.rbase.wrapping_add(self.rlen) {
            self.rbase
        } else {
            next
        }
    }
}

/// Identifies which PCIe0 / WCN7851 MMIO window an access targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WlanMmioRegion {
    Parf,
    Phy,
    PcieCrm,
    PcieSm,
    DmCore,
    Iatu,
    Conf,
    Bar0,
}

/// Unified clean-room model of SM8750 PCIe0 Root Complex and attached WCN7851 Endpoint.
pub struct Sm8750WlanPeach {
    wifi_mac: [u8; 6],
    parf_regs: BTreeMap<u64, u32>,
    phy_regs: BTreeMap<u64, u32>,
    pcie_crm_regs: BTreeMap<u64, u32>,
    pcie_sm_regs: BTreeMap<u64, u32>,
    iatu_regs: BTreeMap<u64, u32>,
    /// Root Port (`0000:00:00.0`, Type 1 bridge) 4 KiB config space + ELBI at `0xf20..0xfc8`.
    rp_cfg: [u8; 4096],
    /// WCN7851 Endpoint (`0000:01:00.0`, Type 0) 4 KiB config space.
    ep_cfg: [u8; 4096],
    /// Whether the last write to EP BAR0 low/high was an all-ones size probe.
    ep_bar0_probing_lo: bool,
    ep_bar0_probing_hi: bool,
    ep_bar0_addr: u64,
    /// MHI / BHI / WCN7851 BAR0 register backing store.
    bar0_regs: BTreeMap<u64, u32>,
    /// WCN7851 internal SoC register space (accessed via BAR0 512 KiB remap window `0x3278`).
    soc_regs: BTreeMap<u32, u32>,
    /// Current 512 KiB BAR0 window selector (`BAR0 + 0x3278`, bits [5:0]).
    bar0_window: u32,
    /// Shadow Register V2 table from `QMI_WLFW_WLAN_CFG_REQ_V01` TLV `0x17` (`BAR0 + 0x900 + idx*4`).
    shadow_v2: Vec<u32>,
    /// Copy Engine SRNG state keyed by physical CE index (`0..16`, `0x01b8_0000 + ce*0x1000`).
    ce_rings: BTreeMap<u32, CeSrngState>,
    /// Data-Path SRNG state for Peach v2 TX (`TCL_DATA`), TX completion (`WBM2SW`),
    /// RX (`REO2SW`), and LMAC RX buffer refill (`RXDMA_BUF`, configured via HTT SRING_SETUP).
    dp_tcl_rings: BTreeMap<u32, DpSrngState>,
    dp_wbm2sw_rings: BTreeMap<u32, DpSrngState>,
    dp_reo2sw_rings: BTreeMap<u32, DpSrngState>,
    dp_rxdma_buf: DpSrngState,
    dp_tx_frames: u64,
    dp_rx_frames: u64,
    reo_tp_writes: u64,
    wbm_tp_writes: u64,
    dp_poll_ticks: u64,
    pending_wbm_comp: VecDeque<(u32, u32, u32)>,
    /// HTC / WMI control plane state.
    htc_ctrl_rx_ce: Option<u32>,
    htc_ready_sent: bool,
    htc_next_ep: u8,
    wmi_ep_id: u8,
    htt_ep_id: u8,
    wmi_rx_ce: Option<u32>,
    wmi_ready_sent: bool,
    /// Host S25 WCN7850 physical Wi-Fi bridge (lazy) & Layer-2 network backend (host TAP or userspace NAT).
    host_wifi: HostWifiBridge,
    net: WlanNetBackend,
    cached_bss: Vec<HostWifiBss>,
    connected_bssid: Option<[u8; 6]>,
    connected_ssid: String,
    connected_freq: u16,
    pending_peer_map: Option<(u8, u16, [u8; 6])>,
    active_data_peer: Option<(u8, u16, [u8; 6])>,
    pending_dp_rx: VecDeque<Vec<u8>>,
    mgmt_seq: u16,
    tsf_us: u64,
    /// Set once `QMI_WLFW_WLAN_MODE_REQ` (0x0022) arrives so we trace CE/SRNG programming cleanly.
    wlan_mode_started: bool,
    soc_trace_budget: u32,
    /// MHI state machine & rings (loaded from CCABAP/ECABAP/CRCBAP on M0 transition).
    mhi_state: u32,
    cmd_ring: MhiRing,
    event_rings: BTreeMap<u32, MhiRing>,
    chan_rings: BTreeMap<u32, MhiRing>,
    /// Pending QRTR packets to deliver over MHI IPCR_IN (ch 21).
    qrtr_tx_queue: VecDeque<Vec<u8>>,
    qrtr_announced: bool,
    qmi_ind_seq: u16,
    /// Diagnostic traces for VMM log.
    traces: Vec<String>,
    /// Pending MSI vector bitmask to raise via host GICv3 SPI doorbells.
    pending_msi_mask: u32,
    /// Diagnostic counters.
    pub conf_reads: u64,
    pub bar0_accesses: u64,
}

impl Sm8750WlanPeach {
    pub fn new(wifi_mac: [u8; 6]) -> Self {
        let mut traces = Vec::new();
        let net = WlanNetBackend::from_env(wifi_mac, &mut traces);
        let mut dev = Self {
            wifi_mac,
            parf_regs: BTreeMap::new(),
            phy_regs: BTreeMap::new(),
            pcie_crm_regs: BTreeMap::new(),
            pcie_sm_regs: BTreeMap::new(),
            iatu_regs: BTreeMap::new(),
            rp_cfg: [0u8; 4096],
            ep_cfg: [0u8; 4096],
            ep_bar0_probing_lo: false,
            ep_bar0_probing_hi: false,
            ep_bar0_addr: SM8750_PCIE0_BAR0_BASE,
            bar0_regs: BTreeMap::new(),
            soc_regs: BTreeMap::new(),
            bar0_window: 0,
            shadow_v2: Vec::new(),
            ce_rings: BTreeMap::new(),
            dp_tcl_rings: BTreeMap::new(),
            dp_wbm2sw_rings: BTreeMap::new(),
            dp_reo2sw_rings: BTreeMap::new(),
            dp_rxdma_buf: DpSrngState::default(),
            dp_tx_frames: 0,
            dp_rx_frames: 0,
            reo_tp_writes: 0,
            wbm_tp_writes: 0,
            dp_poll_ticks: 0,
            pending_wbm_comp: VecDeque::new(),
            htc_ctrl_rx_ce: None,
            htc_ready_sent: false,
            htc_next_ep: 1,
            wmi_ep_id: 0,
            htt_ep_id: 0,
            wmi_rx_ce: None,
            wmi_ready_sent: false,
            host_wifi: HostWifiBridge::new_lazy(),
            net,
            cached_bss: Vec::new(),
            connected_bssid: None,
            connected_ssid: String::new(),
            connected_freq: 2437,
            pending_peer_map: None,
            active_data_peer: None,
            pending_dp_rx: VecDeque::new(),
            mgmt_seq: 1,
            tsf_us: 100_000,
            wlan_mode_started: false,
            soc_trace_budget: 180,
            mhi_state: MHI_STATE_RESET,
            cmd_ring: MhiRing::default(),
            event_rings: BTreeMap::new(),
            chan_rings: BTreeMap::new(),
            qrtr_tx_queue: VecDeque::new(),
            qrtr_announced: false,
            qmi_ind_seq: 1,
            traces,
            pending_msi_mask: 0,
            conf_reads: 0,
            bar0_accesses: 0,
        };
        dev.init_root_port_cfg();
        dev.init_endpoint_cfg();
        dev.init_bar0_mhi_regs();
        dev
    }

    pub fn drain_traces(&mut self) -> Vec<String> {
        std::mem::take(&mut self.traces)
    }

    pub fn wifi_mac(&self) -> [u8; 6] {
        self.wifi_mac
    }

    /// Take and clear the bitmask of pending MSI vectors (`bit i` = MSI vector `i`).
    pub fn take_pending_msi_mask(&mut self) -> u32 {
        let mask = self.pending_msi_mask;
        self.pending_msi_mask = 0;
        mask
    }

    /// Raise a specific MSI vector (0..SM8750_PCIE0_MSI_VECTORS) if MSI is enabled in EP config.
    pub fn raise_msi(&mut self, vector: usize) {
        if vector < SM8750_PCIE0_MSI_VECTORS {
            let msg_ctrl = read_u16_le(&self.ep_cfg, 0x52);
            if (msg_ctrl & 0x0001) != 0 {
                self.pending_msi_mask |= 1u32 << vector;
            }
        }
    }

    fn init_root_port_cfg(&mut self) {
        // Type 1 PCI-to-PCI Bridge (Qualcomm SM8750 PCIe Root Port)
        write_u16_le(&mut self.rp_cfg, 0x00, PCI_VENDOR_QCOM);
        write_u16_le(&mut self.rp_cfg, 0x02, PCI_DEVICE_SM8750_RC);
        write_u16_le(&mut self.rp_cfg, 0x04, 0x0007); // IO | MEM | BusMaster
        write_u16_le(&mut self.rp_cfg, 0x06, 0x0010); // Capabilities List
        write_u32_le(&mut self.rp_cfg, 0x08, 0x0604_0000); // Class 060400 (PCI bridge)
        self.rp_cfg[0x0e] = 0x01; // Header Type 1 (Bridge)
        self.rp_cfg[0x18] = 0x00; // Primary Bus = 0
        self.rp_cfg[0x19] = 0x01; // Secondary Bus = 1
        self.rp_cfg[0x1a] = 0x01; // Subordinate Bus = 1
        // Memory Base/Limit covering 0x3030_0000..0x33ff_ffff
        write_u16_le(&mut self.rp_cfg, 0x20, 0x3030);
        write_u16_le(&mut self.rp_cfg, 0x22, 0x33f0);
        self.rp_cfg[0x34] = 0x70; // Capabilities pointer -> PCIe Cap

        // PCIe Capability (0x70): Root Port, v2
        self.rp_cfg[0x70] = 0x10; // Cap ID = PCIe
        self.rp_cfg[0x71] = 0x00; // Next = none
        write_u16_le(&mut self.rp_cfg, 0x72, 0x0042); // Root Port (4) | v2
        write_u32_le(&mut self.rp_cfg, 0x74, 0x0000_0002); // DEVCAP: MPS 512B
        // LNKCAP: Max Speed Gen3 (3), Max Width x2 (2), DLLLA Reporting (bit 20)
        write_u32_le(&mut self.rp_cfg, 0x7c, 0x0010_0023);
        // LNKSTA (0x82): DLLLA (bit 13) | Negotiated Width x2 (2 << 4) | Speed Gen3 (3)
        write_u16_le(&mut self.rp_cfg, 0x82, 0x2023);
        // LNKCAP2 / LNKCTL2
        write_u32_le(&mut self.rp_cfg, 0x9c, 0x0000_000e); // Gen1/2/3 supported
        write_u16_le(&mut self.rp_cfg, 0xa0, 0x0003); // Target Link Speed = Gen3

        // DWC Port Logic registers (0x700..0x8ff)
        // PORT_LINK_CTRL (0x710): 2 lanes enabled (0x0003_0020)
        write_u32_le(&mut self.rp_cfg, 0x710, 0x0003_0020);
        // LINK_WIDTH_SPEED_CONTROL (0x80c): 2 lanes
        write_u32_le(&mut self.rp_cfg, 0x80c, 0x0000_0200);
        // ELBI_SYS_STTS (0xf28): XMLH_LINK_UP (bit 10)
        write_u32_le(&mut self.rp_cfg, ELBI_SYS_STTS_OFF as usize, 0x0000_0400);
    }

    fn init_endpoint_cfg(&mut self) {
        // Type 0 PCIe Endpoint: Qualcomm WCN7851 (`peach_v2`, 17cb:110e)
        write_u16_le(&mut self.ep_cfg, 0x00, PCI_VENDOR_QCOM);
        write_u16_le(&mut self.ep_cfg, 0x02, PCI_DEVICE_WCN7851_PEACH);
        write_u16_le(&mut self.ep_cfg, 0x04, 0x0000); // Command (enabled by Linux pci core)
        write_u16_le(&mut self.ep_cfg, 0x06, 0x0010); // Status: Capabilities List
        write_u32_le(&mut self.ep_cfg, 0x08, 0x0280_0001); // Class 028000 (Network) Rev 1
        self.ep_cfg[0x0e] = 0x00; // Header Type 0 (Endpoint)
        // 64-bit Memory BAR0 (type bits [2:1] = 0b10 -> 0x4)
        write_u32_le(
            &mut self.ep_cfg,
            0x10,
            (self.ep_bar0_addr as u32 & !0xf) | 0x04,
        );
        write_u32_le(&mut self.ep_cfg, 0x14, (self.ep_bar0_addr >> 32) as u32);
        // Subsystem Vendor/Device ID
        write_u16_le(&mut self.ep_cfg, 0x2c, PCI_VENDOR_QCOM);
        write_u16_le(&mut self.ep_cfg, 0x2e, PCI_DEVICE_WCN7851_PEACH);
        self.ep_cfg[0x34] = 0x40; // Capabilities pointer -> PM Cap
        self.ep_cfg[0x3d] = 0x01; // Interrupt Pin = INTA#

        // 0x40: Power Management Capability (ID 0x01, next 0x50)
        self.ep_cfg[0x40] = 0x01;
        self.ep_cfg[0x41] = 0x50;
        write_u16_le(&mut self.ep_cfg, 0x42, 0x0003); // PM v1.2

        // 0x50: MSI Capability (ID 0x05, next 0x70)
        // Message Control: 64-bit capable (bit 7 = 0x0080), MMC = 5 (32 vectors = 5 << 1 = 0x000a)
        self.ep_cfg[0x50] = 0x05;
        self.ep_cfg[0x51] = 0x70;
        write_u16_le(&mut self.ep_cfg, 0x52, 0x008a);

        // 0x70: PCIe Capability (ID 0x10, next 0x00)
        self.ep_cfg[0x70] = 0x10;
        self.ep_cfg[0x71] = 0x00;
        write_u16_le(&mut self.ep_cfg, 0x72, 0x0002); // Endpoint (0) | v2
        write_u32_le(&mut self.ep_cfg, 0x74, 0x0000_0002); // DEVCAP: MPS 512B
        write_u32_le(&mut self.ep_cfg, 0x7c, 0x0000_0023); // LNKCAP: Gen3 x2
        write_u16_le(&mut self.ep_cfg, 0x82, 0x0023); // LNKSTA: Gen3 x2
    }

    fn init_bar0_mhi_regs(&mut self) {
        // Standard Qualcomm MHI v1 MMIO registers at BAR0 + 0x0000
        self.bar0_regs.insert(MHI_REG_BASE + 0x00, 0x0000_0100); // MHIREGLEN
        self.bar0_regs.insert(MHI_REG_BASE + 0x08, 0x0100_0000); // MHIVER = 1.0.0
        self.bar0_regs.insert(MHI_REG_BASE + 0x10, 0x010a_0808); // MHICFG (NCH=128, NER=8)
        self.bar0_regs.insert(MHI_REG_BASE + 0x18, MHI_CHDB_OFFSET); // CHDBOFF = 0x800
        self.bar0_regs.insert(MHI_REG_BASE + 0x20, MHI_ERDB_OFFSET); // ERDBOFF = 0xc00
        self.bar0_regs.insert(MHI_BHI_OFFSET_REG, BHI_REG_BASE as u32); // BHI_OFFSET = 0x100
        self.bar0_regs.insert(MHI_BHIE_OFFSET_REG, BHIE_REG_BASE as u32); // BHIE_OFFSET = 0x300
        self.bar0_regs.insert(MHI_CTRL_REG, 0x0000_0000); // MHICTRL
        // MHISTATUS: READY=1 (bit 0), MHI_STATE=READY (1 << 8)
        self.bar0_regs.insert(MHI_STATUS_REG, (MHI_STATE_READY << 8) | 0x0001);

        // BHI registers at BAR0 + 0x0100
        self.bar0_regs.insert(BHI_REG_BASE + 0x00, 0x0000_0001); // BHIVER_MINOR
        self.bar0_regs.insert(BHI_REG_BASE + 0x04, 0x0000_0001); // BHIVER_MAJOR
        // BHI_EXECENV (0x128): 0x3 = MHI_EE_AMSS (Mission Mode ready — skips PBL download)
        self.bar0_regs.insert(BHI_EXECENV_REG, MHI_EE_AMSS);
        self.bar0_regs.insert(BHI_REG_BASE + 0x2c, 0x0000_0000); // BHI_STATUS

        // TCSR_SOC_HW_VERSION (0x224): WCN7851 Peach v2.0 (major ver 2 in [11:8])
        self.bar0_regs.insert(WCN7851_SOC_HW_VER_REG, 0x4020_0200);
    }

    /// Determine which BDF (bus, dev, fn) the iATU outbound region 0 currently targets.
    ///
    /// DWC `qcom,pci-msm` reprograms iATU outbound region 0 (`0x000..0x0ff` in `iatu`)
    /// before reading/writing the `conf` MMIO window. If `iatu` has not been programmed yet,
    /// default to `(1, 0, 0)` (WCN7851 EP).
    fn current_conf_target_bdf(&self) -> (u8, u8, u8) {
        let lwr_target = self.iatu_regs.get(&IATU_LWR_TARGET_ADDR).copied().unwrap_or(0);
        if lwr_target == 0 {
            return (1, 0, 0);
        }
        // DWC PCIe CFG0/CFG1 target address format:
        // [31:24] = Bus, [23:19] = Device, [18:16] = Function
        let bus = ((lwr_target >> 24) & 0xff) as u8;
        let dev = ((lwr_target >> 19) & 0x1f) as u8;
        let fn_num = ((lwr_target >> 16) & 0x07) as u8;
        (bus, dev, fn_num)
    }

    pub fn read(&mut self, region: WlanMmioRegion, offset: u64, width: AccessWidth) -> u64 {
        match region {
            WlanMmioRegion::Parf => self.read_parf(offset),
            WlanMmioRegion::Phy => self.read_phy(offset),
            WlanMmioRegion::PcieCrm => self.read_pcie_crm(offset),
            WlanMmioRegion::PcieSm => u64::from(self.pcie_sm_regs.get(&(offset & !3)).copied().unwrap_or(0)),
            WlanMmioRegion::DmCore => self.read_rp_cfg(offset, width),
            WlanMmioRegion::Iatu => u64::from(self.iatu_regs.get(&(offset & !3)).copied().unwrap_or(0)),
            WlanMmioRegion::Conf => self.read_ep_cfg(offset, width),
            WlanMmioRegion::Bar0 => self.read_bar0(offset, width),
        }
    }

    pub fn write(&mut self, region: WlanMmioRegion, offset: u64, width: AccessWidth, value: u64) {
        self.write_with_dma(region, offset, width, value, &|_, _| false, &|_, _| false);
    }

    pub fn write_with_dma(
        &mut self,
        region: WlanMmioRegion,
        offset: u64,
        width: AccessWidth,
        value: u64,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        match region {
            WlanMmioRegion::Parf => {
                self.parf_regs.insert(offset & !3, value as u32);
            }
            WlanMmioRegion::Phy => {
                let aligned = offset & !3;
                self.phy_regs.insert(aligned, value as u32);
                if aligned == 0x440 {
                    self.traces.push(format!(
                        "PCIE0-PHY power ctrl off=0x440 val={:#x} (wlan_active={})",
                        value as u32, self.wlan_mode_started
                    ));
                }
            }
            WlanMmioRegion::PcieCrm => {
                let aligned = offset & !3;
                let v = value as u32;
                self.pcie_crm_regs.insert(aligned, v);
                // Mirror CRM channel-switch trigger writes (`+0x374`) into channel-switch
                // status (`+0x370`) so `crm_channel_switch_complete` succeeds immediately.
                if (aligned & 0xfff) == 0x374 {
                    self.pcie_crm_regs.insert(aligned - 4, v);
                }
            }
            WlanMmioRegion::PcieSm => {
                self.pcie_sm_regs.insert(offset & !3, value as u32);
            }
            WlanMmioRegion::DmCore => self.write_rp_cfg(offset, width, value),
            WlanMmioRegion::Iatu => {
                self.iatu_regs.insert(offset & !3, value as u32);
            }
            WlanMmioRegion::Conf => self.write_ep_cfg(offset, width, value),
            WlanMmioRegion::Bar0 => self.write_bar0(offset, width, value, read_mem, write_mem),
        }
    }

    fn read_parf(&self, offset: u64) -> u64 {
        let aligned = offset & !3;
        match aligned {
            // Link up + L0 state (LTSSM = 0x11, XMLH_LINK_UP = bit 5 | bit 8)
            PARF_LTSSM => {
                let stored = self.parf_regs.get(&PARF_LTSSM).copied().unwrap_or(0);
                u64::from(stored | 0x0000_0111)
            }
            // PM_STTS: L0 active (0)
            PARF_PM_STTS => 0x0000_0000,
            // DEVICE_TYPE: Root Complex (0x4)
            PARF_DEVICE_TYPE => u64::from(self.parf_regs.get(&PARF_DEVICE_TYPE).copied().unwrap_or(0x4)),
            _ => u64::from(self.parf_regs.get(&aligned).copied().unwrap_or(0)),
        }
    }

    fn read_phy(&self, offset: u64) -> u64 {
        let aligned = offset & !3;
        // Stock DT `qcom,phy-status-offset = <0x414>`, `qcom,phy-status-bit = <6>`:
        // In Qualcomm QMP PCIe PHY, PHYSTATUS bit 6 == 0 means PHY ready/locked.
        if aligned == 0x414 {
            return 0x0000_0000;
        }
        u64::from(self.phy_regs.get(&aligned).copied().unwrap_or(0))
    }

    fn read_pcie_crm(&self, offset: u64) -> u64 {
        let aligned = offset & !3;
        if let Some(&v) = self.pcie_crm_regs.get(&aligned) {
            return u64::from(v);
        }
        // `common` window (0x1d05f00 = off 0x4f00): CRM v2 config & version registers
        match aligned {
            0x4f00 => 0x0004_0400, // CFG_PARAM_1: non-zero fields in [23:16] & [15:8]
            0x4f04 => 0x2a22_2222, // CFG_PARAM_2: pwr_states=5, hw_drvs=2, sw_drvs=2, vcds=2, chs=2
            0x4f08 => 0x1400_0000, // CFG_PARAM_3
            0x4f0c => 0x0002_0000, // CRM_VERSION = v2.0
            _ => 0,
        }
    }

    fn read_rp_cfg(&self, offset: u64, width: AccessWidth) -> u64 {
        read_bytes_le(&self.rp_cfg, offset as usize, width)
    }

    fn write_rp_cfg(&mut self, offset: u64, width: AccessWidth, value: u64) {
        let off = offset as usize;
        // Keep read-only Vendor/Device ID and ELBI_SYS_STTS intact
        if off < 4 || off == ELBI_SYS_STTS_OFF as usize {
            return;
        }
        write_bytes_le(&mut self.rp_cfg, off, width, value);
    }

    fn read_ep_cfg(&mut self, offset: u64, width: AccessWidth) -> u64 {
        self.conf_reads += 1;
        // Support both iATU-routed access (`offset < 0x1000`) and ECAM-style offset decoding.
        let (bus, dev, fn_num, reg_off) = if offset < 0x1000 {
            let (b, d, f) = self.current_conf_target_bdf();
            (b, d, f, offset as usize)
        } else {
            let fn_num = ((offset >> 12) & 0x07) as u8;
            let dev = ((offset >> 15) & 0x1f) as u8;
            let bus = ((offset >> 20) & 0xff) as u8;
            (bus, dev, fn_num, (offset & 0xfff) as usize)
        };

        // Only Bus 1 (or 0 if unprogrammed), Device 0, Function 0 has our WCN7851 EP.
        if dev != 0 || fn_num != 0 || (bus != 1 && bus != 0) {
            return all_ones(width);
        }

        // Handle PCI BAR0 size-probe reads
        if reg_off == 0x10 && self.ep_bar0_probing_lo {
            let mask_lo = (!(SM8750_PCIE0_BAR0_SIZE - 1) as u32) | 0x04;
            return u64::from(mask_lo);
        }
        if reg_off == 0x14 && self.ep_bar0_probing_hi {
            let mask_hi = (!(SM8750_PCIE0_BAR0_SIZE - 1) >> 32) as u32;
            return u64::from(mask_hi);
        }

        read_bytes_le(&self.ep_cfg, reg_off, width)
    }

    fn write_ep_cfg(&mut self, offset: u64, width: AccessWidth, value: u64) {
        let (bus, dev, fn_num, reg_off) = if offset < 0x1000 {
            let (b, d, f) = self.current_conf_target_bdf();
            (b, d, f, offset as usize)
        } else {
            let fn_num = ((offset >> 12) & 0x07) as u8;
            let dev = ((offset >> 15) & 0x1f) as u8;
            let bus = ((offset >> 20) & 0xff) as u8;
            (bus, dev, fn_num, (offset & 0xfff) as usize)
        };

        if dev != 0 || fn_num != 0 || (bus != 1 && bus != 0) {
            return;
        }
        // Vendor/Device ID & Class Code are read-only
        if reg_off < 4 || (0x08..0x0c).contains(&reg_off) {
            return;
        }
        // BAR0 low / high sizing and base assignment
        if reg_off == 0x10 && width == AccessWidth::U32 {
            let v = value as u32;
            if v == 0xffff_ffff || v == 0xffff_fff0 {
                self.ep_bar0_probing_lo = true;
            } else {
                self.ep_bar0_probing_lo = false;
                let base_lo = v & !((SM8750_PCIE0_BAR0_SIZE - 1) as u32);
                self.ep_bar0_addr = (self.ep_bar0_addr & 0xffff_ffff_0000_0000) | u64::from(base_lo);
                write_u32_le(&mut self.ep_cfg, 0x10, base_lo | 0x04);
            }
            return;
        }
        if reg_off == 0x14 && width == AccessWidth::U32 {
            let v = value as u32;
            if v == 0xffff_ffff {
                self.ep_bar0_probing_hi = true;
            } else {
                self.ep_bar0_probing_hi = false;
                self.ep_bar0_addr = (self.ep_bar0_addr & 0x0000_0000_ffff_ffff) | (u64::from(v) << 32);
                write_u32_le(&mut self.ep_cfg, 0x14, v);
            }
            return;
        }
        // BAR1..BAR5 are unused (read as 0)
        if (0x18..0x28).contains(&reg_off) {
            return;
        }

        write_bytes_le(&mut self.ep_cfg, reg_off, width, value);
    }

    fn resolve_bar0_soc_addr(&self, aligned: u64) -> Option<u32> {
        // WCN7851 BAR0 512 KiB sliding window `0x80000..0xfffff` controlled by `0x3278`
        if (0x8_0000..0x10_0000).contains(&aligned) {
            let win = self.bar0_window & 0x3f;
            Some((win << 19) | ((aligned as u32) & 0x7_ffff))
        } else if (0x10_0000..0x20_0000).contains(&aligned) {
            // Direct high BAR0 window (if used by CE/SRNG)
            Some(aligned as u32)
        } else {
            None
        }
    }

    fn read_bar0(&mut self, offset: u64, width: AccessWidth) -> u64 {
        self.bar0_accesses += 1;
        let aligned = offset & !3;
        if let Some(soc_addr) = self.resolve_bar0_soc_addr(aligned) {
            // WCN7851 PMM/SoC force-wake status register (`0x01e0_4040`):
            // `hif_soc_wake_request` writes 1 to BAR0+0x3004 and polls 0x01e0_4040 for `0x2` (AWAKE).
            if soc_addr == 0x01e0_4040 {
                return 0x2;
            }
            return u64::from(self.soc_regs.get(&soc_addr).copied().unwrap_or(0));
        }
        let lo = u64::from(self.bar0_regs.get(&aligned).copied().unwrap_or(0));
        if width == AccessWidth::U64 {
            let hi = u64::from(self.bar0_regs.get(&(aligned + 4)).copied().unwrap_or(0));
            return lo | (hi << 32);
        }
        lo
    }

    fn reg_u64(&self, lo_off: u64, hi_off: u64) -> u64 {
        let lo = u64::from(self.bar0_regs.get(&lo_off).copied().unwrap_or(0));
        let hi = u64::from(self.bar0_regs.get(&hi_off).copied().unwrap_or(0));
        lo | (hi << 32)
    }

    fn write_bar0(
        &mut self,
        offset: u64,
        width: AccessWidth,
        value: u64,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        self.bar0_accesses += 1;
        let aligned = offset & !3;
        if aligned == 0x3278 {
            self.bar0_window = value as u32;
            self.bar0_regs.insert(aligned, value as u32);
            return;
        }
        if let Some(soc_addr) = self.resolve_bar0_soc_addr(aligned) {
            self.write_soc_reg(soc_addr, value as u32, read_mem, write_mem);
            return;
        }
            // Shadow Register V2 doorbells (`BAR0 + 0x08fc + idx * 4`, 40 entries)
            // Keep MHI CTRL (0x38) safe from non-MHI writes once WLAN_MODE_REQ has started.
        if (HAL_SHADOW_V2_BASE..HAL_SHADOW_V2_BASE + HAL_SHADOW_V2_COUNT * 4).contains(&aligned) {
            let idx = ((aligned - HAL_SHADOW_V2_BASE) / 4) as usize;
            self.bar0_regs.insert(aligned, value as u32);
            if let Some(&target_soc) = self.shadow_v2.get(idx) {
                self.write_soc_reg(target_soc, value as u32, read_mem, write_mem);
            }
            return;
        }
        // MHI read-only identification & offset registers (BAR0 + 0x0000..0x002c):
        // Never allow non-MHI writes (such as `cnss2` / `qca_cld3` LMAC SRNG init
        // touching offset 0x00..0x50 with page-frame addresses) to corrupt MHI RO regs.
        if aligned <= MHI_BHIE_OFFSET_REG {
            return;
        }
        // Protect MHICTRL (0x38) from accidental PFN writes when high bits [31:16] are non-zero:
        // Valid MHI v1 MHICTRL writes only ever use bits [15:0] (MHI_STATE in [15:8], RESET in bit 1).
        if aligned == MHI_CTRL_REG && (value as u32) > 0x0000_ffff {
            return;
        }
        if width == AccessWidth::U64 {
            self.bar0_regs.insert(aligned, value as u32);
            self.bar0_regs.insert(aligned + 4, (value >> 32) as u32);
        } else {
            self.bar0_regs.insert(aligned, value as u32);
        }

        // 1) MHICTRL transitions (RESET / M0 / M3)
        if aligned == MHI_CTRL_REG {
            let val32 = value as u32;
            if (val32 & 0x02) != 0 {
                // MHICTRL_RESET -> clear RESET bit, transition RESET -> READY
                self.mhi_state = MHI_STATE_READY;
                if !self.wlan_mode_started {
                    self.event_rings.clear();
                    self.chan_rings.clear();
                    self.cmd_ring = MhiRing::default();
                    self.qrtr_tx_queue.clear();
                    self.qrtr_announced = false;
                    self.init_bar0_mhi_regs();
                } else {
                    self.bar0_regs.insert(MHI_CTRL_REG, val32 & !0x02);
                    self.bar0_regs
                        .insert(MHI_STATUS_REG, (MHI_STATE_READY << 8) | 0x0001);
                }
                self.traces.push(format!(
                    "MHI RESET -> READY (val={val32:#x} wlan_active={})",
                    self.wlan_mode_started
                ));
            } else {
                let prev_state = self.mhi_state;
                let target_state = (val32 >> 8) & 0xff;
                self.mhi_state = target_state;
                self.bar0_regs
                    .insert(MHI_STATUS_REG, (target_state << 8) | 0x0001);
                self.traces
                    .push(format!("MHI state {prev_state} -> {target_state} (M0=2)"));
                if target_state == MHI_STATE_M0 && prev_state != 5 {
                    self.mhi_load_contexts(read_mem);
                    // Emit M0 state-change + AMSS EE events on Event Ring 0
                    self.post_mhi_event(
                        0,
                        0,
                        MHI_STATE_M0 << 24,
                        MHI_PKT_TYPE_STATE_CHANGE_EVENT << 16,
                        write_mem,
                    );
                    self.post_mhi_event(
                        0,
                        0,
                        MHI_EE_AMSS << 24,
                        MHI_PKT_TYPE_EE_EVENT << 16,
                        write_mem,
                    );
                } else {
                    self.post_mhi_event(
                        0,
                        0,
                        target_state << 24,
                        MHI_PKT_TYPE_STATE_CHANGE_EVENT << 16,
                        write_mem,
                    );
                }
            }
            return;
        }

        // 2) Command Ring Doorbell (CRDB_LO at 0x68; Linux writes HI at 0x6c first, then LO at 0x68)
        if aligned == MHI_CRDB_LO {
            let new_wp = self.reg_u64(MHI_CRDB_LO, MHI_CRDB_HI);
            self.process_mhi_cmd_ring(new_wp, read_mem, write_mem);
            return;
        }

        // 3) Channel Doorbells (CHDB[0..27] at 0x0800..0x08df, 8 bytes each; LO at +0 triggers)
        //    (0x08fc..0x099b is reserved for HAL Shadow Register V2 doorbells)
        let chdb_base = u64::from(MHI_CHDB_OFFSET);
        if (chdb_base..chdb_base + 28 * 8).contains(&aligned) && ((aligned - chdb_base) & 7) == 0 {
            let ch_id = ((aligned - chdb_base) / 8) as u32;
            let new_wp = self.reg_u64(aligned, aligned + 4);
            self.process_mhi_channel_db(ch_id, new_wp, read_mem, write_mem);
            return;
        }

        // 4) Event Ring Doorbells (ERDB[0..15] at 0x0c00..0x0c7f, 8 bytes each)
        let erdb_base = u64::from(MHI_ERDB_OFFSET);
        if (erdb_base..erdb_base + 16 * 8).contains(&aligned) && ((aligned - erdb_base) & 7) == 0 {
            let er_id = ((aligned - erdb_base) / 8) as u32;
            let new_wp = self.reg_u64(aligned, aligned + 4);
            if let Some(er) = self.event_rings.get_mut(&er_id) {
                er.wp = new_wp;
            }
        }
    }

    fn raise_msi_from_data(&mut self, msi_data: u32) {
        let base_data = u32::from(read_u16_le(&self.ep_cfg, 0x5c));
        let msg_ctrl = read_u16_le(&self.ep_cfg, 0x52);
        let vec_idx = if msi_data >= base_data && (msi_data - base_data) < SM8750_PCIE0_MSI_VECTORS as u32 {
            (msi_data - base_data) as usize
        } else if (msi_data as usize) < SM8750_PCIE0_MSI_VECTORS {
            msi_data as usize
        } else {
            self.traces.push(format!(
                "MSI_FROM_DATA OOB: data={msi_data:#x} base={base_data:#x} ctrl={msg_ctrl:#x}"
            ));
            return;
        };
        self.raise_msi(vec_idx);
    }

    fn write_dp_soc_reg(
        &mut self,
        soc_addr: u32,
        val: u32,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        // 1) TCL_DATA[0..5] config registers (`0x00a4_4918 + idx * 0x78`)
        if (DP_TCL_CFG_BASE..DP_TCL_CFG_BASE + 5 * DP_SRNG_CFG_STRIDE).contains(&soc_addr) {
            let idx = (soc_addr - DP_TCL_CFG_BASE) / DP_SRNG_CFG_STRIDE;
            let reg = (soc_addr - DP_TCL_CFG_BASE) % DP_SRNG_CFG_STRIDE;
            let r = self.dp_tcl_rings.entry(idx).or_default();
            Self::update_dp_srng_cfg(r, reg, val, 8);
            return;
        }
        // 2) TCL_DATA[0..5] HP doorbells (`0x00a4_6000 + idx * 0x8`, +0 = HP, +4 = TP)
        if (DP_TCL_DB_BASE..DP_TCL_DB_BASE + 5 * DP_SRNG_DB_STRIDE).contains(&soc_addr) {
            let idx = (soc_addr - DP_TCL_DB_BASE) / DP_SRNG_DB_STRIDE;
            let off = (soc_addr - DP_TCL_DB_BASE) % DP_SRNG_DB_STRIDE;
            if off == 0 {
                if let Some(r) = self.dp_tcl_rings.get_mut(&idx) {
                    r.hp_dw = val;
                }
                self.dp_process_tcl_tx(idx, read_mem, write_mem);
            } else if off == 4 {
                if let Some(r) = self.dp_tcl_rings.get_mut(&idx) {
                    r.tp_dw = val;
                }
            }
            return;
        }
        // 3) WBM2SW[0..8] config registers (`0x00a3_4e08 + idx * 0x78`)
        if (DP_WBM2SW_CFG_BASE..DP_WBM2SW_CFG_BASE + 8 * DP_SRNG_CFG_STRIDE).contains(&soc_addr) {
            let idx = (soc_addr - DP_WBM2SW_CFG_BASE) / DP_SRNG_CFG_STRIDE;
            let reg = (soc_addr - DP_WBM2SW_CFG_BASE) % DP_SRNG_CFG_STRIDE;
            let r = self.dp_wbm2sw_rings.entry(idx).or_default();
            Self::update_dp_srng_cfg(r, reg, val, 8);
            return;
        }
        // 4) WBM2SW[0..8] doorbells (`0x00a3_70c8 + idx * 0x8`, +0 = HP (HW), +4 = TP (SW))
        if (DP_WBM2SW_DB_BASE..DP_WBM2SW_DB_BASE + 8 * DP_SRNG_DB_STRIDE).contains(&soc_addr) {
            let idx = (soc_addr - DP_WBM2SW_DB_BASE) / DP_SRNG_DB_STRIDE;
            let off = (soc_addr - DP_WBM2SW_DB_BASE) % DP_SRNG_DB_STRIDE;
            if off == 4 {
                let rearm_msi = {
                    let r = self.dp_wbm2sw_rings.entry(idx).or_default();
                    r.tp_dw = val;
                    self.wbm_tp_writes += 1;
                    if r.hp_dw != r.tp_dw && r.msi_data != 0 {
                        if r.shadow_gpa() != 0 {
                            let _ = write_mem(r.shadow_gpa(), &r.hp_dw.to_le_bytes());
                        }
                        Some(r.msi_data)
                    } else {
                        None
                    }
                };
                if !self.pending_wbm_comp.is_empty() {
                    self.flush_wbm_completions(write_mem);
                }
                if let Some(msi) = rearm_msi {
                    self.raise_msi_from_data(msi);
                }
            }
            return;
        }
        // 5) REO2SW[0..8] config registers (`0x00a3_8500 + idx * 0x78`)
        if (DP_REO2SW_CFG_BASE..DP_REO2SW_CFG_BASE + 8 * DP_SRNG_CFG_STRIDE).contains(&soc_addr) {
            let idx = (soc_addr - DP_REO2SW_CFG_BASE) / DP_SRNG_CFG_STRIDE;
            let reg = (soc_addr - DP_REO2SW_CFG_BASE) % DP_SRNG_CFG_STRIDE;
            let r = self.dp_reo2sw_rings.entry(idx).or_default();
            Self::update_dp_srng_cfg(r, reg, val, 8);
            return;
        }
        // 6) REO2SW[0..8] doorbells (`0x00a3_b048 + idx * 0x8`, +0 = HP (HW), +4 = TP (SW))
        if (DP_REO2SW_DB_BASE..DP_REO2SW_DB_BASE + 8 * DP_SRNG_DB_STRIDE).contains(&soc_addr) {
            let idx = (soc_addr - DP_REO2SW_DB_BASE) / DP_SRNG_DB_STRIDE;
            let off = (soc_addr - DP_REO2SW_DB_BASE) % DP_SRNG_DB_STRIDE;
            if off == 4 {
                let rearm_msi = {
                    let r = self.dp_reo2sw_rings.entry(idx).or_default();
                    r.tp_dw = val;
                    self.reo_tp_writes += 1;
                    if r.hp_dw != r.tp_dw && r.msi_data != 0 {
                        if r.shadow_gpa() != 0 {
                            let _ = write_mem(r.shadow_gpa(), &r.hp_dw.to_le_bytes());
                        }
                        Some(r.msi_data)
                    } else {
                        None
                    }
                };
                if let Some(msi) = rearm_msi {
                    self.raise_msi_from_data(msi);
                }
            }
        }
    }

    fn update_dp_srng_cfg(r: &mut DpSrngState, reg: u32, val: u32, default_entry_dw: u32) {
        if r.entry_size_dw == 0 {
            r.entry_size_dw = default_entry_dw;
        }
        match reg {
            0x00 => r.base_lo = val,
            0x04 => {
                r.base_hi = val & 0xff;
                r.size_dw = (val >> 8) & 0xf_ffff;
            }
            0x10 => r.enabled = (val & 0x40) != 0 || val != 0,
            // SRC ring TP shadow pointer (+0x1c/+0x20) or DST ring HP shadow pointer (+0x14/+0x18)
            0x14 | 0x1c => r.shadow_ptr_lo = val,
            0x18 | 0x20 => r.shadow_ptr_hi = val,
            0x30 => {
                if val != 0 {
                    r.entry_size_dw = val;
                }
            }
            // MSI data register (+0x50 for DST/SRC SRNGs)
            0x50 => r.msi_data = val,
            _ => {}
        }
    }

    fn dp_process_tcl_tx(
        &mut self,
        tcl_idx: u32,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        let mut completions: Vec<(u32, u32, u32)> = Vec::new();
        loop {
            let (desc_gpa, next_tp, tp_shadow) = {
                let Some(r) = self.dp_tcl_rings.get_mut(&tcl_idx) else {
                    break;
                };
                if r.base_gpa() == 0 || r.size_dw < 8 || r.tp_dw == r.hp_dw {
                    break;
                }
                let ent = r.entry_size_dw.max(8);
                let gpa = r.base_gpa() + u64::from(r.tp_dw) * 4;
                r.tp_dw = (r.tp_dw + ent) % r.size_dw;
                (gpa, r.tp_dw, r.shadow_gpa())
            };

            let mut desc = [0u8; 32];
            if read_mem(desc_gpa, &mut desc) {
                let w0 = u32::from_le_bytes(desc[0..4].try_into().unwrap());
                let w1 = u32::from_le_bytes(desc[4..8].try_into().unwrap());
                let w2 = u32::from_le_bytes(desc[8..12].try_into().unwrap());
                let w4 = u32::from_le_bytes(desc[16..20].try_into().unwrap());
                let buf_gpa = u64::from(w0) | (u64::from(w1 & 0xff) << 32);
                let comp_ring = (w1 >> 8) & 0x0f;
                // Verified in `dp_tx_hw_enqueue_be`: `w2` bit 1 = `buf_or_ext_desc_type`
                // (`0` = direct linear Ethernet buffer, `1` = `tx_msdu_extension` SG/TSO descriptor).
                let is_ext_desc = (w2 & 0x02) != 0;
                let frame_len = (w4 & 0xffff) as usize;
                let mut frame: Option<Vec<u8>> = None;
                if is_ext_desc && buf_gpa != 0 {
                    // Verified in `dp_tx_send_msdu_multiple`: 6 buffer descriptors at
                    // offsets `24 + i * 8` (`+0`: `ptr_lo`, `+4`: `ptr_hi[7:0] | (len << 16)`).
                    let mut ext = [0u8; 72];
                    if read_mem(buf_gpa, &mut ext) {
                        let mut assembled = Vec::with_capacity(frame_len.clamp(64, 65535));
                        for i in 0..6 {
                            let off = 24 + i * 8;
                            let flo = u32::from_le_bytes(ext[off..off + 4].try_into().unwrap());
                            let fhi_len =
                                u32::from_le_bytes(ext[off + 4..off + 8].try_into().unwrap());
                            let flen = (fhi_len >> 16) as usize;
                            let fgpa = u64::from(flo) | (u64::from(fhi_len & 0xff) << 32);
                            if fgpa == 0 || flen == 0 || flen > 65535 {
                                continue;
                            }
                            let cur = assembled.len();
                            if cur + flen > 65535 {
                                break;
                            }
                            assembled.resize(cur + flen, 0);
                            if !read_mem(fgpa, &mut assembled[cur..cur + flen]) {
                                assembled.truncate(cur);
                                break;
                            }
                        }
                        if assembled.len() >= 14 {
                            frame = Some(assembled);
                        }
                    }
                } else if buf_gpa != 0 && (14..=2048).contains(&frame_len) {
                    let mut buf = vec![0u8; frame_len];
                    if read_mem(buf_gpa, &mut buf) {
                        frame = Some(buf);
                    }
                }
                if let Some(pkt) = frame {
                    self.dp_tx_frames += 1;
                    if self.dp_tx_frames <= 8 || (self.dp_tx_frames % 5000) == 0 {
                        let ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
                        self.traces.push(format!(
                            "DP TX #{}: tcl={tcl_idx} ext={is_ext_desc} len={} eth={ethertype:#06x} comp={comp_ring}",
                            self.dp_tx_frames,
                            pkt.len()
                        ));
                    }
                    self.net.rx_guest_frame(&pkt);
                }
                completions.push((w0, w1, comp_ring));
            }

            if tp_shadow != 0 {
                let _ = write_mem(tp_shadow, &next_tp.to_le_bytes());
            }
        }

        // Emit WBM2SW release completions so guest frees every TX skb immediately, with
        // backpressure queueing so WBM2SW can never overflow past TP under heavy bursts.
        for item in completions {
            self.pending_wbm_comp.push_back(item);
        }
        self.flush_wbm_completions(write_mem);

        // Immediately drain any synchronous replies (ARP / DHCP / DNS / TCP) back via REO2SW
        self.poll_dp_rx(read_mem, write_mem);
    }

    fn flush_wbm_completions(&mut self, write_mem: &dyn Fn(u64, &[u8]) -> bool) {
        // Binary-verified from `g_tcl_wbm_map_array` (`.data+0x10a08` in `qca_cld3_peach_v2.ko`):
        //   [0]={tcl:0, wbm:0, rbm:5}, [1]={tcl:1, wbm:4, rbm:9}, [2]={tcl:2, wbm:2, rbm:7},
        //   [3]={tcl:3, wbm:5, rbm:10}, [4]={tcl:4, wbm:6, rbm:11}.
        // In QCA BE (`hal_rx_buf_return_buf_manager`), RBM 4 = `FW_BM` and RBM 5..=11 =
        // `SW0_BM..=SW6_BM` (`WBM2SW[rbm - 5]`). Using `rbm - 4` shifted TCL0/TCL2 into
        // unpolled WBM2SW[1]/WBM2SW[3] and leaked 70% of `Flow_pool_id 0` TX descriptors!
        let mut comp_msis: Vec<u32> = Vec::new();
        let mut remaining = self.pending_wbm_comp.len();
        while remaining > 0 {
            remaining -= 1;
            let Some((w0, w1, comp_ring)) = self.pending_wbm_comp.pop_front() else {
                break;
            };
            let mapped = comp_ring.saturating_sub(5);
            let wbm_idx = if comp_ring >= 5 && self.dp_wbm2sw_rings.contains_key(&mapped) {
                mapped
            } else if self.dp_wbm2sw_rings.contains_key(&comp_ring) {
                comp_ring
            } else {
                0
            };
            let mut deferred = false;
            if let Some(wbm) = self.dp_wbm2sw_rings.get_mut(&wbm_idx) {
                if wbm.base_gpa() != 0 && wbm.size_dw >= 8 {
                    let ent = wbm.entry_size_dw.max(8);
                    let next_hp = (wbm.hp_dw + ent) % wbm.size_dw;
                    if next_hp == wbm.tp_dw {
                        // Ring is full: keep in backlog and re-notify guest to drain TP.
                        deferred = true;
                        if wbm.msi_data != 0 && !comp_msis.contains(&wbm.msi_data) {
                            comp_msis.push(wbm.msi_data);
                        }
                    } else {
                        let gpa = wbm.base_gpa() + u64::from(wbm.hp_dw) * 4;
                        let mut rel = [0u8; 32];
                        rel[0..4].copy_from_slice(&w0.to_le_bytes());
                        rel[4..8].copy_from_slice(&w1.to_le_bytes());
                        // Binary-verified in `dp_tx_comp_handler_be` (0x3f34bc..0x3f360c):
                        // word 2 bits [2:0] = release_source_module = 0 (`HAL_WBM_REL_SRC_MODULE_TQM`),
                        // bits [16:13] = tqm_release_reason = 0 (`HAL_WBM_TQM_REL_REASON_FRAME_ACKED`),
                        // bit 30 = 0 (use SPT cookie in word 1). Writing 3 (`FW`) routes into
                        // `dp_tx_process_htt_completion_be` and leaks every `tx_desc` + `sk_buff`!
                        rel[8..12].copy_from_slice(&0u32.to_le_bytes());
                        let _ = write_mem(gpa, &rel);
                        wbm.hp_dw = next_hp;
                        if wbm.shadow_gpa() != 0 {
                            let _ = write_mem(wbm.shadow_gpa(), &wbm.hp_dw.to_le_bytes());
                        }
                        if wbm.msi_data != 0 && !comp_msis.contains(&wbm.msi_data) {
                            comp_msis.push(wbm.msi_data);
                        }
                    }
                }
            }
            if deferred {
                self.pending_wbm_comp.push_back((w0, w1, comp_ring));
            }
        }
        for msi in comp_msis {
            self.raise_msi_from_data(msi);
        }
    }

    /// Poll `UserspaceNatGateway` for incoming Ethernet frames (DHCP / DNS / TCP / UDP / ICMP)
    /// and deliver them into the guest via `RXDMA_BUF` + `REO2SW[0]` + MSI.
    pub fn poll_dp_rx(
        &mut self,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        if !self.dp_rxdma_buf.enabled || self.dp_rxdma_buf.base_gpa() == 0 {
            return;
        }
        self.dp_poll_ticks = self.dp_poll_ticks.wrapping_add(1);
        if !self.pending_wbm_comp.is_empty() {
            self.flush_wbm_completions(write_mem);
        }
        // Periodic edge-MSI mitigation watchdog (~20 ms): if any WBM2SW TX completion ring
        // or REO2SW RX ring still has unconsumed descriptors (`hp != tp`) because an edge MSI
        // collided with a guest NAPI masked-IRQ window, re-write shadow HP and re-raise its MSI.
        if (self.dp_poll_ticks % 5) == 0 {
            let mut stuck_msis: Vec<u32> = Vec::new();
            for wbm in self.dp_wbm2sw_rings.values() {
                if wbm.base_gpa() != 0 && wbm.hp_dw != wbm.tp_dw && wbm.msi_data != 0 {
                    if wbm.shadow_gpa() != 0 {
                        let _ = write_mem(wbm.shadow_gpa(), &wbm.hp_dw.to_le_bytes());
                    }
                    if !stuck_msis.contains(&wbm.msi_data) {
                        stuck_msis.push(wbm.msi_data);
                    }
                }
            }
            if let Some(reo) = self.dp_reo2sw_rings.get(&0) {
                if reo.base_gpa() != 0 && reo.hp_dw != reo.tp_dw && reo.msi_data != 0 {
                    if reo.shadow_gpa() != 0 {
                        let _ = write_mem(reo.shadow_gpa(), &reo.hp_dw.to_le_bytes());
                    }
                    if !stuck_msis.contains(&reo.msi_data) {
                        stuck_msis.push(reo.msi_data);
                    }
                }
            }
            for msi in stuck_msis {
                self.raise_msi_from_data(msi);
            }
        }
        let frames = self.net.poll_tx_frames();
        // Never inject RX frames into REO2SW while disconnected or after WMI_PEER_DELETE,
        // otherwise `dp_rx_process_be` sees a torn-down peer_id.
        let Some((_, active_peer_id, _)) = self.active_data_peer else {
            self.pending_dp_rx.clear();
            return;
        };
        if self.connected_bssid.is_none() {
            self.pending_dp_rx.clear();
            return;
        }
        for f in frames {
            if self.pending_dp_rx.len() < 1024 {
                self.pending_dp_rx.push_back(f);
            }
        }
        if self.pending_dp_rx.is_empty() {
            return;
        }
        // Read guest-updated RXDMA_BUF HP from remote HP GPA
        let rxdma_hp_gpa = u64::from(self.soc_regs.get(&0x00ff_0000).copied().unwrap_or(0))
            | (u64::from(self.soc_regs.get(&0x00ff_0004).copied().unwrap_or(0) & 0xff) << 32);
        if rxdma_hp_gpa != 0 {
            let mut hp_bytes = [0u8; 4];
            if read_mem(rxdma_hp_gpa, &mut hp_bytes) {
                self.dp_rxdma_buf.hp_dw = u32::from_le_bytes(hp_bytes);
            }
        }

        let mut reo_msi = None;
        while let Some(frame) = self.pending_dp_rx.front().cloned() {
            if frame.len() < 14 || frame.len() > 1600 {
                self.pending_dp_rx.pop_front();
                continue;
            }
            // Check REO2SW[0] ring has room ONLY when the guest is actively advancing TP via MMIO/shadow_v2,
            // preventing any false deadlock if REO2SW TP uses an untracked doorbell path.
            let reo_has_room = if self.reo_tp_writes > 0 {
                self.dp_reo2sw_rings
                    .get(&0)
                    .map(|reo| {
                        if reo.base_gpa() == 0 || reo.size_dw < 8 {
                            return false;
                        }
                        let reo_ent = reo.entry_size_dw.max(8);
                        ((reo.hp_dw + reo_ent) % reo.size_dw) != reo.tp_dw
                    })
                    .unwrap_or(false)
            } else {
                true
            };
            if !reo_has_room {
                break;
            }
            // 1) Pop one RX buffer from RXDMA_BUF ring (8B/entry: addr_lo, addr_hi | cookie)
            if self.dp_rxdma_buf.size_dw < 2 || self.dp_rxdma_buf.tp_dw == self.dp_rxdma_buf.hp_dw {
                break;
            }
            let ent = self.dp_rxdma_buf.entry_size_dw.max(2);
            let rxdma_desc_gpa = self.dp_rxdma_buf.base_gpa() + u64::from(self.dp_rxdma_buf.tp_dw) * 4;
            let mut rxdma_desc = [0u8; 8];
            if !read_mem(rxdma_desc_gpa, &mut rxdma_desc) {
                break;
            }
            self.pending_dp_rx.pop_front();
            let buf_lo = u32::from_le_bytes(rxdma_desc[0..4].try_into().unwrap());
            let buf_hi_cookie = u32::from_le_bytes(rxdma_desc[4..8].try_into().unwrap());
            let buf_gpa = u64::from(buf_lo) | (u64::from(buf_hi_cookie & 0xff) << 32);
            self.dp_rxdma_buf.tp_dw = (self.dp_rxdma_buf.tp_dw + ent) % self.dp_rxdma_buf.size_dw;
            if self.dp_rxdma_buf.shadow_gpa() != 0 {
                let _ = write_mem(
                    self.dp_rxdma_buf.shadow_gpa(),
                    &self.dp_rxdma_buf.tp_dw.to_le_bytes(),
                );
            }
            if buf_gpa == 0 {
                continue;
            }

            // 2) Write Peach v2 RX TLV header (120 bytes) + Ethernet frame into guest RX skb buffer
            let mut pkt = vec![0u8; PEACH_RX_PKT_TLV_SIZE + frame.len()];
            // `hal_rx_tlv_first_msdu_get_be`: bit 60 of u64 at +12 -> bit 4 of byte +19
            // `hal_rx_tlv_last_msdu_get_be`:  bit 61 of u64 at +12 -> bit 5 of byte +19
            pkt[19] = 0x30;
            // `hal_rx_msdu_get_reo_destination_indication_be`: bits [37:33] of u64 at +20 -> bits [5:1] of byte +24.
            // Must be non-zero (1 = REO2SW1) or `dp_fisa_rx` frees the skb immediately!
            pkt[24] = 0x02;
            // `hal_rx_msdu_flow_idx_invalid_be`: bit 13 of u32 at +36 -> bit 5 of byte +37.
            // Marks no HW FSE flow match so `dp_fisa_rx` passes every frame directly to `dp_rx_packet_cbk`.
            pkt[37] = 0x20;
            // `hal_rx_msdu_start_msdu_len_get_be`: u32 at +40, bits [13:0] = msdu_len
            let len_w = (frame.len() as u32) & 0x3fff;
            pkt[40..44].copy_from_slice(&len_w.to_le_bytes());
            // `hal_rx_tlv_decap_format_get_be`: byte +45 bits [1:0] = 1 (HAL_HW_RX_DECAP_FORMAT_ETH2)
            pkt[45] = 0x01;
            // `hal_rx_tlv_msdu_done_get_be`: bit 31 of u32 at +60 -> bit 7 of byte +63
            pkt[63] = 0x80;
            // `hal_rx_peer_meta_data_get_peach`: u32 at +84 = sw_peer_id (connected AP)
            pkt[84..88].copy_from_slice(&u32::from(active_peer_id).to_le_bytes());
            pkt[PEACH_RX_PKT_TLV_SIZE..].copy_from_slice(&frame);
            if !write_mem(buf_gpa, &pkt) {
                continue;
            }

            // 3) Post 32-byte REO2SW descriptor to REO2SW[0]
            let Some(reo) = self.dp_reo2sw_rings.get_mut(&0) else {
                break;
            };
            if reo.base_gpa() == 0 || reo.size_dw < 8 {
                break;
            }
            let reo_ent = reo.entry_size_dw.max(8);
            let reo_gpa = reo.base_gpa() + u64::from(reo.hp_dw) * 4;
            let mut reo_desc = [0u8; 32];
            // +0..+8: buf_addr_info (echo addr_lo + addr_hi|sw_buffer_cookie)
            reo_desc[0..4].copy_from_slice(&buf_lo.to_le_bytes());
            reo_desc[4..8].copy_from_slice(&buf_hi_cookie.to_le_bytes());
            // +8..+12: rx_mpdu_desc_info (msdu_count=1 in bits [7:0], fragment_flag=0)
            reo_desc[8..12].copy_from_slice(&1u32.to_le_bytes());
            // +12..+16: peer_meta_data (sw_peer_id mapped by HTT_T2H_MSG_TYPE_PEER_MAP_V2)
            reo_desc[12..16].copy_from_slice(&u32::from(active_peer_id).to_le_bytes());
            // +16..+20: rx_msdu_desc_info: bit0=first_msdu, bit1=last_msdu, bit2=continuation(0), bits[16:3]=msdu_len
            reo_desc[16..20].copy_from_slice(&(((frame.len() as u32) << 3) | 0x3).to_le_bytes());
            // +28: byte 28 bits [2:1] = push_reason (1 = ROUTING_INSTRUCTION -> 0x02, non-zero!)
            reo_desc[28] = 0x02;
            let _ = write_mem(reo_gpa, &reo_desc);
            reo.hp_dw = (reo.hp_dw + reo_ent) % reo.size_dw;
            if reo.shadow_gpa() != 0 {
                let _ = write_mem(reo.shadow_gpa(), &reo.hp_dw.to_le_bytes());
            }
            if reo.msi_data != 0 {
                reo_msi = Some(reo.msi_data);
            }
            self.dp_rx_frames += 1;
            if self.dp_rx_frames <= 8 || (self.dp_rx_frames % 5000) == 0 {
                let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
                let reo_hp = reo.hp_dw;
                let reo_tp = reo.tp_dw;
                let reo_sz = reo.size_dw;
                let stats = self.net.stats_tag();
                self.traces.push(format!(
                    "DP RX #{}: len={} eth={ethertype:#06x} buf={buf_gpa:#x} reo={reo_hp}/{reo_tp}/{reo_sz} tp_wr={} rxdma={}/{} pend={} {stats}",
                    self.dp_rx_frames,
                    frame.len(),
                    self.reo_tp_writes,
                    self.dp_rxdma_buf.hp_dw,
                    self.dp_rxdma_buf.tp_dw,
                    self.pending_dp_rx.len(),
                ));
            }
        }
        if let Some(msi) = reo_msi {
            self.raise_msi_from_data(msi);
        }
    }

    fn write_soc_reg(
        &mut self,
        soc_addr: u32,
        val: u32,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        self.soc_regs.insert(soc_addr, val);
        if !(CE_REG_BASE..CE_REG_END).contains(&soc_addr) {
            self.write_dp_soc_reg(soc_addr, val, read_mem, write_mem);
            return;
        }
        let ce_id = (soc_addr - CE_REG_BASE) >> 12;
        let reg = soc_addr & 0xfff;
        let ce = self.ce_rings.entry(ce_id).or_default();
        match reg {
            0x000 => ce.base_lo = val,
            0x004 => {
                ce.base_hi = val & 0xff;
                ce.size_dw = (val >> 8) & 0xf_ffff;
            }
            0x010 => ce.enabled = (val & 0x40) != 0,
            0x01c => ce.tp_addr_lo = val,
            0x020 => ce.tp_addr_hi = val,
            0x030 => ce.entry_size_dw = val,
            0x050 => ce.msi_data = val,
            0x058 => ce.st_base_lo = val,
            0x05c => {
                ce.st_base_hi = val & 0xff;
                ce.st_size_dw = (val >> 8) & 0xf_ffff;
            }
            0x068 => ce.st_enabled = (val & 0x40) != 0,
            0x06c => ce.st_hp_addr_lo = val,
            0x070 => ce.st_hp_addr_hi = val,
            0x0a8 => ce.st_msi_data = val,
            0x400 => {
                ce.hp_dw = val;
                let is_rx = ce.is_rx();
                let (en, st_en, sz, st_sz, msi, st_msi) = (
                    ce.enabled,
                    ce.st_enabled,
                    ce.size_dw,
                    ce.st_size_dw,
                    ce.msi_data,
                    ce.st_msi_data,
                );
                if (ce_id != 3 || val <= 4) && (ce_id != 5 || val <= 4) && self.soc_trace_budget > 0 {
                    self.soc_trace_budget -= 1;
                    self.traces.push(format!(
                        "CE{ce_id} HP={val} rx={is_rx} en={en}/{st_en} sz={sz}/{st_sz} msi={msi:#x}/{st_msi:#x}"
                    ));
                }
                if is_rx {
                    // Physical CE5 = logical ce2 (HTC_CTRL_RSVD_SVC + WMI_CONTROL_SVC RX).
                    // Send HTC_MSG_READY_ID (1) once CE5 DST ring is refilled with RX buffers.
                    if ce_id == 5 && val > 0 && !self.htc_ready_sent {
                        self.htc_ctrl_rx_ce = Some(ce_id);
                        self.wmi_rx_ce = Some(ce_id);
                        self.htc_ready_sent = true;
                        let mut ready = Vec::with_capacity(28);
                        // 8B HTC frame header: ep=0, flags=0, payload_len=20, ctrl=0
                        ready.extend_from_slice(&[0x00, 0x00]);
                        ready.extend_from_slice(&20u16.to_le_bytes());
                        ready.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                        // 20B HTC_READY_EX_MSG (msg_id=1 = HTC_MSG_READY_ID)
                        ready.extend_from_slice(&HTC_MSG_READY_ID.to_le_bytes());
                        ready.extend_from_slice(&32u16.to_le_bytes()); // credit_count
                        ready.extend_from_slice(&2048u16.to_le_bytes()); // credit_size
                        ready.push(64); // max_endpoints
                        ready.push(0); // reserved
                        // HTC_READY_EXT_MSG extra fields: max_msgs_per_htc_bundle=1 in byte[9] (u32>>8)
                        ready.extend_from_slice(&0x0000_0100u32.to_le_bytes());
                        ready.extend_from_slice(&0u32.to_le_bytes()); // alt_data_credit_size
                        ready.extend_from_slice(&0u32.to_le_bytes()); // reserved
                        self.traces.push(format!(
                            "HTC queued READY(id=1) on phys CE{ce_id} (dst_hp={val})"
                        ));
                        self.ce_enqueue_rx(ce_id, ready);
                    }
                    self.ce_flush_rx(ce_id, read_mem, write_mem);
                } else {
                    self.ce_process_tx(ce_id, read_mem, write_mem);
                }
            }
            0x404 => ce.tp_dw = val,
            0x408 => ce.st_hp_dw = val,
            0x40c => ce.st_tp_dw = val,
            _ => {}
        }
    }

    fn ce_enqueue_rx(&mut self, ce_id: u32, payload: Vec<u8>) {
        if let Some(ce) = self.ce_rings.get_mut(&ce_id) {
            ce.pending_rx.push_back(payload);
        }
    }

    fn ce_flush_rx(
        &mut self,
        ce_id: u32,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        let mut raise_msi_data = None;
        loop {
            let (dst_desc_gpa, st_desc_gpa, dst_next_tp, dst_tp_shadow, st_next_hp, st_hp_shadow, st_msi, pkt) = {
                let Some(ce) = self.ce_rings.get_mut(&ce_id) else {
                    break;
                };
                if !ce.st_enabled || ce.size_dw < 2 || ce.st_size_dw < 4 {
                    break;
                }
                if ce.tp_dw == ce.hp_dw {
                    break;
                }
                let Some(pkt) = ce.pending_rx.pop_front() else {
                    break;
                };
                let dst_desc_gpa = ce.base_gpa() + u64::from(ce.tp_dw) * 4;
                let st_desc_gpa = ce.st_base_gpa() + u64::from(ce.st_hp_dw) * 4;
                let dst_next_tp = (ce.tp_dw + 2) % ce.size_dw;
                let st_next_hp = (ce.st_hp_dw + 4) % ce.st_size_dw;
                ce.tp_dw = dst_next_tp;
                ce.st_hp_dw = st_next_hp;
                (
                    dst_desc_gpa,
                    st_desc_gpa,
                    dst_next_tp,
                    ce.tp_shadow_gpa(),
                    st_next_hp,
                    ce.st_hp_shadow_gpa(),
                    ce.st_msi_data,
                    pkt,
                )
            };

            let mut dst_desc = [0u8; 8];
            if !read_mem(dst_desc_gpa, &mut dst_desc) {
                self.traces.push(format!("CE{ce_id} RX read_mem dst failed @ {dst_desc_gpa:#x}"));
                break;
            }
            let buf_lo = u32::from_le_bytes(dst_desc[0..4].try_into().unwrap());
            let buf_hi = u32::from_le_bytes(dst_desc[4..8].try_into().unwrap()) & 0xff;
            let buf_gpa = u64::from(buf_lo) | (u64::from(buf_hi) << 32);
            if buf_gpa != 0 {
                let _ = write_mem(buf_gpa, &pkt);
            }
            // WCN7851 hal_ce_srng_dst_status_desc (16B): word0[31:16] = nbytes
            let mut st_desc = [0u8; 16];
            let w0 = (pkt.len() as u32) << 16;
            st_desc[0..4].copy_from_slice(&w0.to_le_bytes());
            let _ = write_mem(st_desc_gpa, &st_desc);
            if dst_tp_shadow != 0 {
                let _ = write_mem(dst_tp_shadow, &dst_next_tp.to_le_bytes());
            }
            if st_hp_shadow != 0 {
                let _ = write_mem(st_hp_shadow, &st_next_hp.to_le_bytes());
            }
            raise_msi_data = Some(st_msi);
        }
        if let Some(msi_data) = raise_msi_data {
            self.raise_msi_from_data(msi_data);
        }
    }

    fn ce_process_tx(
        &mut self,
        ce_id: u32,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        let mut packets = Vec::new();
        let mut raise_msi_data = None;
        let mut guard = 0usize;
        while guard < 64 {
            guard += 1;
            let (src_desc_gpa, next_tp, tp_shadow, msi_data) = {
                let Some(ce) = self.ce_rings.get_mut(&ce_id) else {
                    break;
                };
                if !ce.enabled || ce.size_dw < 4 || ce.tp_dw == ce.hp_dw {
                    break;
                }
                let stride = if ce.entry_size_dw >= 4 { ce.entry_size_dw } else { 4 };
                let desc_gpa = ce.base_gpa() + u64::from(ce.tp_dw) * 4;
                let next_tp = (ce.tp_dw + stride) % ce.size_dw;
                ce.tp_dw = next_tp;
                (desc_gpa, next_tp, ce.tp_shadow_gpa(), ce.msi_data)
            };
            let mut desc = [0u8; 16];
            if !read_mem(src_desc_gpa, &mut desc) {
                break;
            }
            let w0 = u32::from_le_bytes(desc[0..4].try_into().unwrap());
            let w1 = u32::from_le_bytes(desc[4..8].try_into().unwrap());
            let _w2 = u32::from_le_bytes(desc[8..12].try_into().unwrap());
            let buf_gpa = u64::from(w0) | (u64::from(w1 & 0xff) << 32);
            // WCN7851 hal_ce_srng_src_desc: word1[31:16] = nbytes (word2[15:0] = meta_data)
            let len = ((w1 >> 16) & 0xffff) as usize;
            let mut payload = vec![0u8; len.min(4096)];
            if !payload.is_empty() && buf_gpa != 0 {
                let _ = read_mem(buf_gpa, &mut payload);
            }
            if tp_shadow != 0 {
                let _ = write_mem(tp_shadow, &next_tp.to_le_bytes());
            }
            raise_msi_data = Some(msi_data);
            packets.push(payload);
        }
        if let Some(msi_data) = raise_msi_data {
            self.raise_msi_from_data(msi_data);
        }
        for pkt in packets {
            self.handle_htc_tx(ce_id, &pkt, read_mem, write_mem);
        }
    }

    fn wmi_push_tlv(buf: &mut Vec<u8>, tag: u16, payload: &[u8]) {
        // Qualcomm WMI TLV parser (`wmitlv_check_and_pad_event_tlvs`) requires every
        // TLV to start and end on a 4-byte boundary. Round length up to 4 bytes and
        // zero-pad so variable-length `ARRAY_BYTE` payloads (e.g. 802.11 beacons)
        // never misalign subsequent TLVs.
        let padded_len = (payload.len() + 3) & !3;
        let hdr = (u32::from(tag) << 16) | (padded_len as u32);
        buf.extend_from_slice(&hdr.to_le_bytes());
        buf.extend_from_slice(payload);
        let pad = padded_len - payload.len();
        if pad > 0 {
            buf.extend_from_slice(&[0u8; 4][..pad]);
        }
    }

    fn send_wmi_event(
        &mut self,
        event_id: u32,
        tlv_payload: &[u8],
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        let Some(rx_ce) = self.wmi_rx_ce else {
            return;
        };
        let ep = self.wmi_ep_id;
        if ep == 0 {
            return;
        }
        let body_len = 4 + tlv_payload.len();
        let mut frame = Vec::with_capacity(8 + body_len);
        // 8B HTC frame header: ep, flags=0, payload_len, ctrl=0
        frame.push(ep);
        frame.push(0);
        frame.extend_from_slice(&(body_len as u16).to_le_bytes());
        frame.extend_from_slice(&[0u8; 4]);
        // 4B WMI event header: event_id[23:0]
        frame.extend_from_slice(&(event_id & 0x00ff_ffff).to_le_bytes());
        frame.extend_from_slice(tlv_payload);
        self.ce_enqueue_rx(rx_ce, frame);
        self.ce_flush_rx(rx_ce, read_mem, write_mem);
    }

    fn send_wmi_service_ready(
        &mut self,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        let mut tlvs = Vec::with_capacity(384);

        // TLV[0]: tag 0x020 (WMI_SERVICE_READY_EVENT_FIXED_PARAM), 128B (0x80) payload (132B with 4B TLV hdr)
        let mut fixed = [0u8; 128];
        fixed[0..4].copy_from_slice(&0x0100_0001u32.to_le_bytes()); // sw_version (@+4)
        fixed[4..8].copy_from_slice(&PEACH_WMI_ABI_VER0.to_le_bytes()); // abi_ver0 (@+8)
        fixed[8..12].copy_from_slice(&PEACH_WMI_ABI_VER1.to_le_bytes()); // abi_ver1 (@+12)
        fixed[12..16].copy_from_slice(&PEACH_WMI_ABI_NS0.to_le_bytes()); // abi_ns0 (@+16)
        fixed[16..20].copy_from_slice(&PEACH_WMI_ABI_NS1.to_le_bytes()); // abi_ns1 (@+20)
        fixed[20..24].copy_from_slice(&PEACH_WMI_ABI_NS2.to_le_bytes()); // abi_ns2 (@+24)
        fixed[24..28].copy_from_slice(&PEACH_WMI_ABI_NS3.to_le_bytes()); // abi_ns3 (@+28)
        // phy_capability (@+32 -> payload[28]): 11G | 11A | 11N | 11AC | 11AX (0x3f)
        fixed[28..32].copy_from_slice(&0x0000_003fu32.to_le_bytes());
        // max_frag_entry (@+36 -> payload[32])
        fixed[32..36].copy_from_slice(&6u32.to_le_bytes());
        // num_rf_chains (@+40 -> payload[36]): 2
        fixed[36..40].copy_from_slice(&2u32.to_le_bytes());
        // ht_cap_info (@+44 -> payload[40])
        fixed[40..44].copy_from_slice(&0x01efu32.to_le_bytes());
        // vht_cap_info (@+48 -> payload[44])
        fixed[44..48].copy_from_slice(&0x339b_79b2u32.to_le_bytes());
        // vht_supp_mcs (@+52 -> payload[48])
        fixed[48..52].copy_from_slice(&0xfffa_fffau32.to_le_bytes());
        // hw_min_tx_power (@+56 -> payload[52]), hw_max_tx_power (@+60 -> payload[56])
        fixed[52..56].copy_from_slice(&0u32.to_le_bytes());
        fixed[56..60].copy_from_slice(&63u32.to_le_bytes());
        // max_bcn_ie_size (@+72 -> payload[68])
        fixed[68..72].copy_from_slice(&1024u32.to_le_bytes());
        // num_mem_reqs (@+76 -> payload[72]) = 0
        fixed[72..76].copy_from_slice(&0u32.to_le_bytes());
        // max_num_scan_channels (@+80 -> payload[76]) = 64
        fixed[76..80].copy_from_slice(&64u32.to_le_bytes());
        // hw_bd_id (@+84 -> payload[80]) = 0x26
        fixed[80..84].copy_from_slice(&0x26u32.to_le_bytes());
        // max_bssid / num_vdevs (@+108..+128 -> payload[104..124])
        fixed[104..108].copy_from_slice(&2u32.to_le_bytes());
        fixed[108..112].copy_from_slice(&32u32.to_le_bytes());
        fixed[116..120].copy_from_slice(&4u32.to_le_bytes());
        Self::wmi_push_tlv(&mut tlvs, 0x020, &fixed);

        // TLV[1]: tag 0x021 (HAL_REG_CAPABILITIES), 56B (0x38) payload (60B with 4B TLV hdr)
        let mut reg = [0u8; 56];
        reg[0..4].copy_from_slice(&0x0000_003au32.to_le_bytes()); // eeprom_rd = FCC
        reg[16..20].copy_from_slice(&0x0000_03ffu32.to_le_bytes()); // wireless_modes 2G+5G
        reg[20..24].copy_from_slice(&2412u32.to_le_bytes()); // low_2ghz_chan
        reg[24..28].copy_from_slice(&2484u32.to_le_bytes()); // high_2ghz_chan
        reg[28..32].copy_from_slice(&5180u32.to_le_bytes()); // low_5ghz_chan
        reg[32..36].copy_from_slice(&5825u32.to_le_bytes()); // high_5ghz_chan
        Self::wmi_push_tlv(&mut tlvs, 0x021, &reg);

        // TLV[2]: tag 0x010 (ARRAY_UINT32 wmi_service_bitmap), 32 u32s = 128B (4 service bits per u32!)
        // In Qualcomm WMI TLV (`is_service_enabled_tlv`), service id `s < 128` lives at
        // `word = s >> 2`, `bit = s & 3`!
        let mut svc_bitmap = [0u32; 32];
        for svc_id in [49usize, 76usize, 77usize, 92usize, 98usize, 117usize] {
            // 76 = WMI_SERVICE_MGMT_TX_WMI, 77 = WMI_SERVICE_EXT_MSG, 98 = WMI_SERVICE_11AX,
            // 117 (0x75) = WMI_TLV_SERVICE_REGULATORY_DB (enables WMI_REG_CHAN_LIST_CC_EVENTID)
            svc_bitmap[svc_id >> 2] |= 1u32 << (svc_id & 3);
        }
        let mut svc_bytes = Vec::with_capacity(128);
        for w in svc_bitmap {
            svc_bytes.extend_from_slice(&w.to_le_bytes());
        }
        Self::wmi_push_tlv(&mut tlvs, 0x010, &svc_bytes);

        // TLV[3]: tag 0x012 (ARRAY_STRUCT mem_reqs), empty
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);

        // TLV[4]: tag 0x010 (ARRAY_UINT32 wmi_service_ext_bitmap), 16B
        Self::wmi_push_tlv(&mut tlvs, 0x010, &[0u8; 16]);

        // First send WMI_SERVICE_AVAILABLE_EVENTID (0x0003) so `wmi_save_ext_service_bitmap`
        // populates `service_ext_bitmap` (IDs 128..255) and `service_ext2_bitmap` (IDs 256..511)
        // BEFORE `wma_rx_service_ready_event` calls `is_service_enabled_tlv` (which returns 0 for
        // ALL service IDs whenever `service_ext_bitmap == NULL`).
        // TLV[0]: tag 0x22f (WMI_SERVICE_AVAILABLE_EVENT_FIXED_PARAM): 24B total (4B hdr + 4B offset + 16B bitmap)
        // (`save_ext_service_bitmap_tlv` copies 16B from `tlv_ptr + 8`).
        let mut avail = Vec::with_capacity(64);
        let mut avail_fixed = [0u8; 20];
        avail_fixed[0..4].copy_from_slice(&128u32.to_le_bytes()); // wmi_service_segment_offset
        // Wire service IDs in ext_bitmap (128..255):
        //   139 (0x8b) = WMI_SERVICE_MGMT_TX_WMI (mgmt TX via WMI_MGMT_TX_SEND_CMDID 0x7008)
        //   140 (0x8c) = WMI_SERVICE_EXT_MSG (wait for SERVICE_READY_EXT before WMI_INIT_CMDID)
        //   145 (0x91) = WMI_SERVICE_11AX_EXT
        let ext_w0: u32 =
            (1u32 << (139 - 128)) | (1u32 << (140 - 128)) | (1u32 << (145 - 128));
        avail_fixed[4..8].copy_from_slice(&ext_w0.to_le_bytes());
        Self::wmi_push_tlv(&mut avail, 0x22f, &avail_fixed);
        Self::wmi_push_tlv(&mut avail, 0x010, &[0u8; 32]); // 8 u32s = 256 ext2 service bits (256..511)
        self.send_wmi_event(WMI_SERVICE_AVAILABLE_EVENTID, &avail, read_mem, write_mem);

        self.traces.push(format!(
            "WMI sent SERVICE_AVAILABLE + SERVICE_READY_EVENTID (len={}) on ep={}",
            tlvs.len(),
            self.wmi_ep_id
        ));
        self.send_wmi_event(WMI_SERVICE_READY_EVENTID, &tlvs, read_mem, write_mem);

        // Follow up with WMI_SERVICE_READY_EXT_EVENTID (0x4009) + initial regulatory rules
        // so `psoc` already has 2.4/5 GHz reg rules before `reg_save_reg_rules_to_pdev` runs.
        self.send_wmi_service_ready_ext(read_mem, write_mem);
        self.send_wmi_reg_chan_list_cc(read_mem, write_mem);
    }

    fn send_wmi_service_ready_ext(
        &mut self,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        let mut tlvs = Vec::with_capacity(640);

        // TLV[0]: tag 0x1ac (WMI_SERVICE_READY_EXT_EVENT_FIXED_PARAM), 76B (0x4c) payload
        // Offsets in `extract_service_ready_ext_tlv` include 4B TLV header (payload = off - 4):
        //   +4 (payload[0]): default_dbs_hw_mode_index = 0
        //   +8 (payload[4]): num_msdu_desc = 1024
        //   +52 (payload[48]): max_nlo_ssids = 16
        //   +56 (payload[52]): num_pkt_filters = 16
        //   +60 (payload[56]): num_max_sta_vdevs = 2
        //   +64 (payload[60]): bss_color_switch_count = 0
        //   +72 (payload[68]): default_conc_scan_config_bits = 0
        let mut fixed = [0u8; 76];
        fixed[0..4].copy_from_slice(&0u32.to_le_bytes()); // default_dbs_hw_mode_index
        fixed[4..8].copy_from_slice(&1024u32.to_le_bytes()); // num_msdu_desc
        fixed[48..52].copy_from_slice(&16u32.to_le_bytes()); // max_nlo_ssids
        fixed[52..56].copy_from_slice(&16u32.to_le_bytes()); // num_pkt_filters
        fixed[56..60].copy_from_slice(&2u32.to_le_bytes()); // num_max_sta_vdevs
        Self::wmi_push_tlv(&mut tlvs, 0x1ac, &fixed);

        // TLV[1]: tag 0x212 (WMI_SOC_MAC_PHY_HW_MODE_CAPS), 8B payload
        //   +4 (payload[0]): num_hw_modes = 1
        //   +8 (payload[4]): num_chainmask_tables = 0
        let mut hw_mode_hdr = [0u8; 8];
        hw_mode_hdr[0..4].copy_from_slice(&1u32.to_le_bytes()); // num_hw_modes = 1
        hw_mode_hdr[4..8].copy_from_slice(&0u32.to_le_bytes()); // num_chainmask_tables = 0
        Self::wmi_push_tlv(&mut tlvs, 0x212, &hw_mode_hdr);

        // TLV[2]: tag 0x012 (ARRAY_STRUCT hw_mode_caps), 1 elem * 16B (each elem has 4B TLV hdr + 12B)
        //   +4: hw_mode_id = 0 (WMI_HOST_HW_MODE_SINGLE)
        //   +8: phy_id_map = 1 (bit 0 -> 1 MAC/PHY entry)
        //   +12: hw_mode_config_type = 0
        let mut hw_mode_arr = Vec::with_capacity(16);
        let mut hw_mode_elem = [0u8; 12];
        hw_mode_elem[0..4].copy_from_slice(&0u32.to_le_bytes()); // hw_mode_id = 0
        hw_mode_elem[4..8].copy_from_slice(&1u32.to_le_bytes()); // phy_id_map = 0x1
        hw_mode_elem[8..12].copy_from_slice(&0u32.to_le_bytes()); // hw_mode_config_type = 0
        Self::wmi_push_tlv(&mut hw_mode_arr, 0x1ad, &hw_mode_elem);
        Self::wmi_push_tlv(&mut tlvs, 0x012, &hw_mode_arr);

        // TLV[3]: tag 0x012 (ARRAY_STRUCT mac_phy_caps), 1 elem * 240B (0xf0 = 4B TLV hdr + 236B)
        //   +4  (payload[0]):   hw_mode_id = 0
        //   +8  (payload[4]):   pdev_id = 1 (WMI_PDEV_ID_1ST = 1 -> mapped to pdev 0)
        //   +12 (payload[8]):   phy_id = 0
        //   +16 (payload[12]):  supported_flags = 0x3f (2G + 5G + 11n + 11ac + 11ax)
        //   +20 (payload[16]):  supported_bands = 0x3 (2G | 5G)
        //   +24 (payload[20]):  ampdu_density = 0
        //   +28 (payload[24]):  max_bw_supported_2G = 1 (40 MHz)
        //   +32 (payload[28]):  ht_cap_info_2G = 0x01ef
        //   +36 (payload[32]):  vht_cap_info_2G = 0x339b79b2
        //   +40 (payload[36]):  vht_supp_mcs_2G = 0xfffafffa
        //   +44 (payload[40]):  he_cap_info_2G = 0x0000_0001 (non-zero HE cap!)
        //   +48 (payload[44]):  he_supp_mcs_2G = 0xfffafffa
        //   +52 (payload[48]):  tx_chain_mask_2G = 0x3
        //   +56 (payload[52]):  rx_chain_mask_2G = 0x3
        //   +60 (payload[56]):  max_bw_supported_5G = 2 (80 MHz)
        //   +64 (payload[60]):  ht_cap_info_5G = 0x01ef
        //   +68 (payload[64]):  vht_cap_info_5G = 0x339b79b2
        //   +72 (payload[68]):  vht_supp_mcs_5G = 0xfffafffa
        //   +76 (payload[72]):  he_cap_info_5G = 0x0000_0001 (non-zero HE cap!)
        //   +80 (payload[76]):  he_supp_mcs_5G = 0xfffafffa
        //   +84 (payload[80]):  tx_chain_mask_5G = 0x3
        //   +88 (payload[84]):  rx_chain_mask_5G = 0x3
        //   +92..+104 (payload[88..100]): he_cap_phy_info_2G[3] (12B)
        //   +104..+116 (payload[100..112]): he_cap_phy_info_5G[3] (12B)
        //   +196 (payload[192]): chainmask_table_id = 0
        //   +200 (payload[196]): lmac_id = 0
        //   +204 (payload[200]): he_cap_info_2G_ext = 0x0000_0001
        //   +208 (payload[204]): he_cap_info_5G_ext = 0x0000_0001
        //   +216 (payload[212]): wireless_modes = 0x0000_03ff (2G+5G)
        //   +220 (payload[216]): low_2ghz_chan_freq = 2412
        //   +224 (payload[220]): high_2ghz_chan_freq = 2484
        //   +228 (payload[224]): low_5ghz_chan_freq = 5180
        //   +232 (payload[228]): high_5ghz_chan_freq = 5825
        let mut mac_phy_arr = Vec::with_capacity(240);
        let mut mp = [0u8; 236];
        mp[0..4].copy_from_slice(&0u32.to_le_bytes()); // hw_mode_id
        mp[4..8].copy_from_slice(&1u32.to_le_bytes()); // pdev_id = 1
        mp[8..12].copy_from_slice(&0u32.to_le_bytes()); // phy_id = 0
        mp[12..16].copy_from_slice(&0x0000_003fu32.to_le_bytes()); // supported_flags
        mp[16..20].copy_from_slice(&0x0000_0003u32.to_le_bytes()); // supported_bands = 2G|5G
        mp[24..28].copy_from_slice(&1u32.to_le_bytes()); // max_bw_supported_2G
        mp[28..32].copy_from_slice(&0x01efu32.to_le_bytes()); // ht_cap_info_2G
        mp[32..36].copy_from_slice(&0x339b_79b2u32.to_le_bytes()); // vht_cap_info_2G
        mp[36..40].copy_from_slice(&0xfffa_fffau32.to_le_bytes()); // vht_supp_mcs_2G
        mp[40..44].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // he_cap_info_2G
        mp[44..48].copy_from_slice(&0xfffa_fffau32.to_le_bytes()); // he_supp_mcs_2G
        mp[48..52].copy_from_slice(&0x3u32.to_le_bytes()); // tx_chain_mask_2G
        mp[52..56].copy_from_slice(&0x3u32.to_le_bytes()); // rx_chain_mask_2G
        mp[56..60].copy_from_slice(&2u32.to_le_bytes()); // max_bw_supported_5G
        mp[60..64].copy_from_slice(&0x01efu32.to_le_bytes()); // ht_cap_info_5G
        mp[64..68].copy_from_slice(&0x339b_79b2u32.to_le_bytes()); // vht_cap_info_5G
        mp[68..72].copy_from_slice(&0xfffa_fffau32.to_le_bytes()); // vht_supp_mcs_5G
        mp[72..76].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // he_cap_info_5G
        mp[76..80].copy_from_slice(&0xfffa_fffau32.to_le_bytes()); // he_supp_mcs_5G
        mp[80..84].copy_from_slice(&0x3u32.to_le_bytes()); // tx_chain_mask_5G
        mp[84..88].copy_from_slice(&0x3u32.to_le_bytes()); // rx_chain_mask_5G
        mp[88..92].copy_from_slice(&0x0000_0002u32.to_le_bytes()); // he_cap_phy_info_2G[0] (40MHz)
        mp[100..104].copy_from_slice(&0x0000_0004u32.to_le_bytes()); // he_cap_phy_info_5G[0] (80MHz)
        mp[200..204].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // he_cap_info_2G_ext
        mp[204..208].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // he_cap_info_5G_ext
        mp[212..216].copy_from_slice(&0x0000_03ffu32.to_le_bytes()); // wireless_modes
        mp[216..220].copy_from_slice(&2412u32.to_le_bytes()); // low_2ghz
        mp[220..224].copy_from_slice(&2484u32.to_le_bytes()); // high_2ghz
        mp[224..228].copy_from_slice(&5180u32.to_le_bytes()); // low_5ghz
        mp[228..232].copy_from_slice(&5825u32.to_le_bytes()); // high_5ghz
        Self::wmi_push_tlv(&mut mac_phy_arr, 0x1ae, &mp);
        Self::wmi_push_tlv(&mut tlvs, 0x012, &mac_phy_arr);

        // TLV[4]: tag 0x214 (WMI_SOC_HAL_REG_CAPABILITIES), 4B payload: num_phy = 1
        Self::wmi_push_tlv(&mut tlvs, 0x214, &1u32.to_le_bytes());

        // TLV[5]: tag 0x012 (ARRAY_STRUCT hal_reg_capabilities_ext), 1 elem * 44B (0x2c = 4B hdr + 40B)
        let mut reg_arr = Vec::with_capacity(44);
        let mut reg = [0u8; 40];
        reg[0..4].copy_from_slice(&0u32.to_le_bytes()); // phy_id = 0
        reg[4..8].copy_from_slice(&0x0000_003au32.to_le_bytes()); // eeprom_reg_domain = FCC
        reg[20..24].copy_from_slice(&0x0000_03ffu32.to_le_bytes()); // wireless_modes
        reg[24..28].copy_from_slice(&2412u32.to_le_bytes()); // low_2ghz_chan
        reg[28..32].copy_from_slice(&2484u32.to_le_bytes()); // high_2ghz_chan
        reg[32..36].copy_from_slice(&5180u32.to_le_bytes()); // low_5ghz_chan
        reg[36..40].copy_from_slice(&5825u32.to_le_bytes()); // high_5ghz_chan
        Self::wmi_push_tlv(&mut reg_arr, 0x215, &reg);
        Self::wmi_push_tlv(&mut tlvs, 0x012, &reg_arr);

        // TLV[6..12]: remaining optional/empty TLVs of 0x4009 (13 total)
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]); // [6] chainmask_tables (elem=12B)
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]); // [7] chainmask_caps (elem=12B)
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]); // [8] dbr_ring_caps (elem=20B)
        Self::wmi_push_tlv(&mut tlvs, 0x2bc, &[0u8; 4]); // [9] spectral_bin_scaling_params (8B -> 4B payload)
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]); // [10] sar_caps (elem=24B)
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]); // [11] scan_radio_caps (elem=28B)
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]); // [12] ext_hal_reg_caps (elem=8B)

        self.traces.push(format!(
            "WMI sent SERVICE_READY_EXT_EVENTID (len={}) on ep={}",
            tlvs.len(),
            self.wmi_ep_id
        ));
        self.send_wmi_event(WMI_SERVICE_READY_EXT_EVENTID, &tlvs, read_mem, write_mem);
    }

    fn send_wmi_ready(
        &mut self,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        let mut tlvs = Vec::with_capacity(96);
        // TLV[0]: tag 0x023 (WMI_READY_EVENT_FIXED_PARAM), 76B (0x4c) payload
        let mut fixed = [0u8; 76];
        fixed[0..4].copy_from_slice(&PEACH_WMI_ABI_VER0.to_le_bytes());
        fixed[4..8].copy_from_slice(&PEACH_WMI_ABI_VER1.to_le_bytes());
        fixed[8..12].copy_from_slice(&PEACH_WMI_ABI_NS0.to_le_bytes());
        fixed[12..16].copy_from_slice(&PEACH_WMI_ABI_NS1.to_le_bytes());
        fixed[16..20].copy_from_slice(&PEACH_WMI_ABI_NS2.to_le_bytes());
        fixed[20..24].copy_from_slice(&PEACH_WMI_ABI_NS3.to_le_bytes());
        fixed[24..28].copy_from_slice(&self.wifi_mac[0..4]);
        fixed[28] = self.wifi_mac[4];
        fixed[29] = self.wifi_mac[5];
        // Exact `extract_ready_event_params_tlv` layout in `qca_cld3_peach_v2.ko` (offsets include 4B TLV hdr):
        //   +36 (fixed[32..36]): status = 0 (SUCCESS)
        //   +40 (fixed[36..40]): num_dscp_table = 0
        //   +44 (fixed[40..44]): num_extra_mac_addr = 0 (TLV[1] is empty)
        //   +48 (fixed[44..48]): num_total_peer = 32 (MUST be non-zero so `init_deinit_ready_event_handler`
        //                         calls `dp_peer_map_attach_wifi3` and allocates `soc->peer_hash.bins`!)
        //   +52 (fixed[48..52]): num_extra_peer = 8
        //   +56 (fixed[52..56]): max_ast_index = 64
        //   +72 (fixed[68..72]): num_msdu_desc = 1024
        fixed[32..36].copy_from_slice(&0u32.to_le_bytes());
        fixed[40..44].copy_from_slice(&0u32.to_le_bytes());
        fixed[44..48].copy_from_slice(&32u32.to_le_bytes());
        fixed[48..52].copy_from_slice(&8u32.to_le_bytes());
        fixed[52..56].copy_from_slice(&64u32.to_le_bytes());
        fixed[68..72].copy_from_slice(&1024u32.to_le_bytes());
        Self::wmi_push_tlv(&mut tlvs, 0x023, &fixed);

        // TLV[1]: tag 0x013 (ARRAY_FIXED_STRUCT extra_mac_addr), empty
        Self::wmi_push_tlv(&mut tlvs, 0x013, &[]);

        self.traces.push(format!(
            "WMI sent READY_EVENTID (mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
            self.wifi_mac[0],
            self.wifi_mac[1],
            self.wifi_mac[2],
            self.wifi_mac[3],
            self.wifi_mac[4],
            self.wifi_mac[5]
        ));
        self.send_wmi_event(WMI_READY_EVENTID, &tlvs, read_mem, write_mem);
        self.send_wmi_reg_chan_list_cc(read_mem, write_mem);
    }

    fn send_wmi_reg_chan_list_cc(
        &mut self,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        // Exact `evt_attr_list(0x03a001)` schema verified against `qca_cld3_peach_v2.ko`
        // (`extract_reg_chan_list_update_event_tlv`):
        //   TLV[0]: tag 0x261, 0x3c (60B) total = 56B payload
        //   TLV[1]: tag 0x012 (ARRAY_STRUCT), elem size 0x10 (16B = 4B hdr + 12B reg rule)
        //   TLV[2]: tag 0x012 (ARRAY_STRUCT), empty
        let mut tlvs = Vec::with_capacity(144);
        let mut fixed = [0u8; 56];
        fixed[0..4].copy_from_slice(&0u32.to_le_bytes()); // status_code = REG_SET_CC_STATUS_PASS (0)
        fixed[4..8].copy_from_slice(&0u32.to_le_bytes()); // phy_id = 0
        fixed[8..12].copy_from_slice(b"US\0\0"); // alpha2 = "US"
        fixed[12..16].copy_from_slice(&1u32.to_le_bytes()); // num_phy = 1 (must be > phy_id!)
        fixed[16..20].copy_from_slice(&0x003au32.to_le_bytes()); // domain_code = FCC
        fixed[20..24].copy_from_slice(&0x003au32.to_le_bytes()); // reg_dmn_pair = FCC
        fixed[24..28].copy_from_slice(&840u32.to_le_bytes()); // ctry_code = US (840)
        fixed[28..32].copy_from_slice(&1u32.to_le_bytes()); // dfs_region = REG_FCC_DFS_REGION (1)
        fixed[32..36].copy_from_slice(&20u32.to_le_bytes()); // min_bw_2g = 20 MHz
        fixed[36..40].copy_from_slice(&40u32.to_le_bytes()); // max_bw_2g = 40 MHz
        fixed[40..44].copy_from_slice(&20u32.to_le_bytes()); // min_bw_5g = 20 MHz
        fixed[44..48].copy_from_slice(&80u32.to_le_bytes()); // max_bw_5g = 80 MHz
        fixed[48..52].copy_from_slice(&1u32.to_le_bytes()); // num_2g_reg_rules = 1
        fixed[52..56].copy_from_slice(&2u32.to_le_bytes()); // num_5g_reg_rules = 2
        Self::wmi_push_tlv(&mut tlvs, 0x261, &fixed);

        let rules: [(u16, u16, u16, u8, u8, u16); 3] = [
            // 2.4 GHz (ch 1..13)
            (2402, 2482, 40, 30, 6, 0),
            // 5 GHz UNII-1/2A (ch 36..64)
            (5170, 5330, 80, 24, 6, 0),
            // 5 GHz UNII-2C/3 (ch 100..165)
            (5490, 5835, 80, 30, 6, 0),
        ];
        let mut rules_arr = Vec::with_capacity(rules.len() * 16);
        for (start_freq, end_freq, max_bw, reg_power, ant_gain, flags) in rules {
            let mut r = [0u8; 12];
            r[0..2].copy_from_slice(&start_freq.to_le_bytes());
            r[2..4].copy_from_slice(&end_freq.to_le_bytes());
            r[4..6].copy_from_slice(&max_bw.to_le_bytes());
            r[6] = reg_power;
            r[7] = ant_gain;
            r[8..10].copy_from_slice(&flags.to_le_bytes());
            Self::wmi_push_tlv(&mut rules_arr, 0x262, &r);
        }
        Self::wmi_push_tlv(&mut tlvs, 0x012, &rules_arr);
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);

        self.traces
            .push("WMI sent REG_CHAN_LIST_CC_EVENTID (US/FCC 2G+5G)".to_string());
        self.send_wmi_event(WMI_REG_CHAN_LIST_CC_EVENTID, &tlvs, read_mem, write_mem);
    }

    fn send_htc_credit_return(
        &mut self,
        ep_id: u8,
        credits: u8,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        let Some(rx_ce) = self.htc_ctrl_rx_ce else {
            return;
        };
        // 8B HTC header (ep=0, flags=HTC_FLAGS_RECV_TRAILER=0x02, payload_len=8, ctrl[0]=trailer_len=8)
        // + 4B HTC_RECORD_HDR (record_id=HTC_RECORD_CREDITS=1, record_len=4, 0, 0)
        // + 4B HTC_CREDIT_REPORT (endpoint_id, credits, 0, 0)
        let frame = vec![
            0x00, 0x02, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x01, 0x04, 0x00, 0x00, ep_id, credits, 0x00, 0x00,
        ];
        self.ce_enqueue_rx(rx_ce, frame);
        self.ce_flush_rx(rx_ce, read_mem, write_mem);
    }

    fn handle_wmi_cmd(
        &mut self,
        cmd_id: u32,
        body: &[u8],
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        // Always replenish 1 HTC TX credit to WMI endpoint so host never stalls after WMI_INIT_CMDID.
        let wmi_ep = self.wmi_ep_id;
        self.send_htc_credit_return(wmi_ep, 1, read_mem, write_mem);
        match cmd_id {
            WMI_INIT_CMDID => {
                if !self.wmi_ready_sent {
                    self.wmi_ready_sent = true;
                    self.send_wmi_ready(read_mem, write_mem);
                }
            }
            WMI_VDEV_START_REQUEST_CMDID => {
                let vdev_id = if body.len() >= 12 {
                    u32::from_le_bytes(body[8..12].try_into().unwrap())
                } else {
                    0
                };
                let mut tlvs = Vec::with_capacity(64);
                let mut fixed = [0u8; 56];
                fixed[0..4].copy_from_slice(&vdev_id.to_le_bytes());
                fixed[8..12].copy_from_slice(&0u32.to_le_bytes()); // resp_type = START
                fixed[12..16].copy_from_slice(&0u32.to_le_bytes()); // status = OK
                Self::wmi_push_tlv(&mut tlvs, 0x028, &fixed);
                self.send_wmi_event(WMI_VDEV_START_RESP_EVENTID, &tlvs, read_mem, write_mem);
            }
            WMI_VDEV_STOP_CMDID => {
                let vdev_id = if body.len() >= 12 {
                    u32::from_le_bytes(body[8..12].try_into().unwrap())
                } else {
                    0
                };
                self.connected_bssid = None;
                let mut tlvs = Vec::with_capacity(24);
                Self::wmi_push_tlv(&mut tlvs, 0x029, &vdev_id.to_le_bytes());
                self.send_wmi_event(WMI_VDEV_STOPPED_EVENTID, &tlvs, read_mem, write_mem);
            }
            WMI_PEER_DELETE_CMDID => {
                if body.len() >= 20 {
                    let vdev_id = u32::from_le_bytes(body[8..12].try_into().unwrap());
                    let mac_w0 = u32::from_le_bytes(body[12..16].try_into().unwrap());
                    let mac_w1 = u32::from_le_bytes(body[16..20].try_into().unwrap());
                    let mut peer_mac = [0u8; 6];
                    peer_mac[0..4].copy_from_slice(&body[12..16]);
                    peer_mac[4] = body[16];
                    peer_mac[5] = body[17];
                    if let Some((_, _, p_mac)) = self.pending_peer_map {
                        if p_mac == peer_mac {
                            self.pending_peer_map = None;
                        }
                    }
                    if let Some((a_vdev, a_peer_id, a_mac)) = self.active_data_peer {
                        if a_mac == peer_mac {
                            self.active_data_peer = None;
                            self.connected_bssid = None;
                            // Notify `dp_rx_peer_unmap_handler` via CE3 BEFORE peer delete resp so
                            // `dp_peer_delete` never hits its unmap timeout recovery panic.
                            self.send_htt_peer_unmap(a_vdev, a_peer_id, &a_mac, read_mem, write_mem);
                        }
                    }
                    let mut tlvs = Vec::with_capacity(24);
                    let mut fixed = [0u8; 16];
                    fixed[0..4].copy_from_slice(&vdev_id.to_le_bytes());
                    fixed[4..8].copy_from_slice(&mac_w0.to_le_bytes());
                    fixed[8..12].copy_from_slice(&mac_w1.to_le_bytes());
                    Self::wmi_push_tlv(&mut tlvs, 0x1c3, &fixed);
                    self.send_wmi_event(WMI_PEER_DELETE_RESP_EVENTID, &tlvs, read_mem, write_mem);
                }
            }
            WMI_START_SCAN_CMDID => {
                self.handle_wmi_start_scan(body, read_mem, write_mem);
            }
            WMI_STOP_SCAN_CMDID => {
                let scan_req_id = body.get(8..12).map(|b| u32::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);
                let scan_id = body.get(12..16).map(|b| u32::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);
                let vdev_id = body.get(20..24).map(|b| u32::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);
                self.send_wmi_scan_event(0x2, 1, 2412, scan_req_id, scan_id, vdev_id, read_mem, write_mem);
            }
            WMI_MGMT_TX_SEND_CMDID => {
                self.handle_wmi_mgmt_tx(body, read_mem, write_mem);
            }
            WMI_REQUEST_LINK_STATS_CMDID => {
                self.handle_wmi_link_stats_req(body, read_mem, write_mem);
            }
            WMI_PDEV_SUSPEND_CMDID | WMI_WOW_ENABLE_CMDID => {
                // Reply with HTC_MSG_SEND_SUSPEND_COMPLETE (0x0006) on ep=0 so
                // `pmo_core_psoc_suspend_target` (both non-WoW `0x11001` and WoW `0x13004`)
                // receives `ucfg_pmo_psoc_target_suspend_acknowledge` without timing out.
                if let Some(rx_ce) = self.htc_ctrl_rx_ce {
                    let mut ack = Vec::with_capacity(12);
                    ack.extend_from_slice(&[0x00, 0x00]); // ep=0, flags=0
                    ack.extend_from_slice(&4u16.to_le_bytes());
                    ack.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                    ack.extend_from_slice(&HTC_MSG_SEND_SUSPEND_COMPLETE.to_le_bytes());
                    ack.extend_from_slice(&0u16.to_le_bytes());
                    self.traces.push(format!(
                        "HTC sent SEND_SUSPEND_COMPLETE (0x0006) for cmd={cmd_id:#x}"
                    ));
                    self.ce_enqueue_rx(rx_ce, ack);
                    self.ce_flush_rx(rx_ce, read_mem, write_mem);
                }
            }
            WMI_PDEV_RESUME_CMDID => {
                // Reply with WMI_PDEV_RESUME_EVENTID (0x0001_1001):
                // evt_attr_list(0x11001): TLV[0] tag 0x167, 8B total = 4B payload (pdev_id=1).
                let mut tlvs = Vec::with_capacity(16);
                Self::wmi_push_tlv(&mut tlvs, 0x167, &1u32.to_le_bytes());
                self.traces.push("WMI sent PDEV_RESUME_EVENTID (0x11001)".to_string());
                self.send_wmi_event(WMI_PDEV_RESUME_EVENTID, &tlvs, read_mem, write_mem);
            }
            WMI_WOW_HOSTWAKEUP_FROM_SLEEP_CMDID => {
                // Reply with WMI_WOW_WAKEUP_HOST_EVENTID (0x0001_3001) (9 TLVs per
                // evt_attr_list(0x13001)) + HTC_MSG_WAKEUP_FROM_SUSPEND_ID (0x0008).
                let mut tlvs = Vec::with_capacity(96);
                let fixed = [0u8; 20]; // vdev_id=0, flag=0, wake_reason=0, data_len=0
                Self::wmi_push_tlv(&mut tlvs, 0x031, &fixed);
                Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
                Self::wmi_push_tlv(&mut tlvs, 0x011, &[]);
                for _ in 0..6 {
                    Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
                }
                self.send_wmi_event(WMI_WOW_WAKEUP_HOST_EVENTID, &tlvs, read_mem, write_mem);
                if let Some(rx_ce) = self.htc_ctrl_rx_ce {
                    let mut ack = Vec::with_capacity(12);
                    ack.extend_from_slice(&[0x00, 0x00]);
                    ack.extend_from_slice(&4u16.to_le_bytes());
                    ack.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                    ack.extend_from_slice(&HTC_MSG_WAKEUP_FROM_SUSPEND_ID.to_le_bytes());
                    ack.extend_from_slice(&0u16.to_le_bytes());
                    self.traces.push("WMI WOW_WAKEUP_HOST + HTC WAKEUP_FROM_SUSPEND (0x0008)".to_string());
                    self.ce_enqueue_rx(rx_ce, ack);
                    self.ce_flush_rx(rx_ce, read_mem, write_mem);
                }
            }
            WMI_VDEV_DELETE_CMDID => {
                let vdev_id = body
                    .get(8..12)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                    .unwrap_or(0);
                // evt_attr_list(0x5006): TLV[0] tag 0x1c2, 8B total = 4B payload (vdev_id)
                let mut tlvs = Vec::with_capacity(16);
                Self::wmi_push_tlv(&mut tlvs, 0x1c2, &vdev_id.to_le_bytes());
                self.send_wmi_event(WMI_VDEV_DELETE_RESP_EVENTID, &tlvs, read_mem, write_mem);
            }
            WMI_VDEV_INSTALL_KEY_CMDID => {
                // Reply with WMI_VDEV_INSTALL_KEY_COMPLETE_EVENTID (0x5003, tag 0x2a, 24B payload)
                if body.len() >= 28 {
                    let mut tlvs = Vec::with_capacity(32);
                    let mut fixed = [0u8; 24];
                    fixed[0..4].copy_from_slice(&body[8..12]); // vdev_id
                    fixed[4..12].copy_from_slice(&body[12..20]); // peer_macaddr
                    fixed[12..16].copy_from_slice(&body[20..24]); // key_ix
                    fixed[16..20].copy_from_slice(&body[24..28]); // key_flags
                    fixed[20..24].copy_from_slice(&0u32.to_le_bytes()); // status = OK
                    Self::wmi_push_tlv(&mut tlvs, 0x02a, &fixed);
                    self.send_wmi_event(
                        WMI_VDEV_INSTALL_KEY_COMPLETE_EVENTID,
                        &tlvs,
                        read_mem,
                        write_mem,
                    );
                }
            }
            WMI_PEER_CREATE_CMDID => {
                // Record the created peer; defer `HTT_T2H_MSG_TYPE_PEER_MAP_V2` until
                // `WMI_PEER_ASSOC_CMDID` (after `cdp_peer_setup` / `dp_peer_find_hash_add`
                // has inserted the peer into `soc->peer_hash`).
                if body.len() >= 20 {
                    let vdev_id = u32::from_le_bytes(body[8..12].try_into().unwrap()) as u8;
                    let mut peer_mac = [0u8; 6];
                    peer_mac[0..4].copy_from_slice(&body[12..16]);
                    peer_mac[4] = body[16];
                    peer_mac[5] = body[17];
                    let peer_id: u16 = if peer_mac == self.wifi_mac { 2 } else { 1 };
                    self.pending_peer_map = Some((vdev_id, peer_id, peer_mac));
                }
            }
            WMI_PEER_ASSOC_CMDID => {
                if let Some((vdev_id, peer_id, peer_mac)) = self.pending_peer_map.take() {
                    self.active_data_peer = Some((vdev_id, peer_id, peer_mac));
                    self.send_htt_peer_map(vdev_id, peer_id, &peer_mac, read_mem, write_mem);
                }
            }
            WMI_PDEV_SET_REGDOMAIN_CMDID => {
                self.send_wmi_reg_chan_list_cc(read_mem, write_mem);
            }
            WMI_VDEV_DOWN_CMDID => {
                self.connected_bssid = None;
            }
            WMI_PDEV_SET_PARAM_CMDID
            | WMI_VDEV_CREATE_CMDID
            | WMI_VDEV_UP_CMDID
            | WMI_VDEV_SET_PARAM_CMDID => {}
            _ => {}
        }
    }

    fn send_htt_t2h(
        &mut self,
        msg: &[u8],
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        // `HTT_DATA_MSG_SVC (0x300)` RX pipe is logical CE1 -> physical CE3 on Peach v2.
        let rx_ce = if self.ce_rings.get(&3).map(|c| c.st_enabled).unwrap_or(false) {
            3
        } else if let Some(ce) = self.wmi_rx_ce {
            ce
        } else {
            return;
        };
        let ep = self.htt_ep_id;
        if ep == 0 {
            return;
        }
        let mut frame = Vec::with_capacity(8 + msg.len());
        frame.push(ep);
        frame.push(0);
        frame.extend_from_slice(&(msg.len() as u16).to_le_bytes());
        frame.extend_from_slice(&[0u8; 4]);
        frame.extend_from_slice(msg);
        self.ce_enqueue_rx(rx_ce, frame);
        self.ce_flush_rx(rx_ce, read_mem, write_mem);
    }

    fn send_htt_peer_map(
        &mut self,
        vdev_id: u8,
        peer_id: u16,
        peer_mac: &[u8; 6],
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        // `dp_htt_t2h_msg_handler` msg_type 0x1e (HTT_T2H_MSG_TYPE_PEER_MAP_V2, 28B):
        //   [0]=0x1e, [1]=vdev_id, [2..4]=peer_id, [4..10]=peer_mac,
        //   [10..12]=hw_peer_id, [12..14]=ast_hash(0), [14..16]=flags(0), [16..28]=0
        let mut msg = [0u8; 28];
        msg[0] = 0x1e;
        msg[1] = vdev_id;
        msg[2..4].copy_from_slice(&peer_id.to_le_bytes());
        msg[4..10].copy_from_slice(peer_mac);
        msg[10..12].copy_from_slice(&peer_id.to_le_bytes());
        self.traces.push(format!(
            "HTT sent PEER_MAP_V2(CE3) vdev={vdev_id} peer_id={peer_id} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            peer_mac[0], peer_mac[1], peer_mac[2], peer_mac[3], peer_mac[4], peer_mac[5]
        ));
        self.send_htt_t2h(&msg, read_mem, write_mem);
    }

    fn send_htt_peer_unmap(
        &mut self,
        vdev_id: u8,
        peer_id: u16,
        peer_mac: &[u8; 6],
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        // `dp_htt_t2h_msg_handler` msg_type 0x1f (HTT_T2H_MSG_TYPE_PEER_UNMAP_V2, 20B):
        //   [0]=0x1f, [1]=vdev_id, [2..4]=peer_id, [4..10]=peer_mac,
        //   [10]=is_wds(0), [16..18]=free_peer_id(0xffff)
        let mut msg = [0u8; 20];
        msg[0] = 0x1f;
        msg[1] = vdev_id;
        msg[2..4].copy_from_slice(&peer_id.to_le_bytes());
        msg[4..10].copy_from_slice(peer_mac);
        msg[16..18].copy_from_slice(&0xffffu16.to_le_bytes());
        self.traces.push(format!(
            "HTT sent PEER_UNMAP_V2(CE3) vdev={vdev_id} peer_id={peer_id} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            peer_mac[0], peer_mac[1], peer_mac[2], peer_mac[3], peer_mac[4], peer_mac[5]
        ));
        self.send_htt_t2h(&msg, read_mem, write_mem);
    }

    fn send_wmi_scan_event(
        &mut self,
        event_type: u32,
        reason: u32,
        channel_freq: u32,
        scan_req_id: u32,
        scan_id: u32,
        vdev_id: u32,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        self.tsf_us = self.tsf_us.wrapping_add(10_000);
        let mut tlvs = Vec::with_capacity(40);
        let mut fixed = [0u8; 32];
        fixed[0..4].copy_from_slice(&event_type.to_le_bytes());
        fixed[4..8].copy_from_slice(&reason.to_le_bytes());
        fixed[8..12].copy_from_slice(&channel_freq.to_le_bytes());
        fixed[12..16].copy_from_slice(&scan_req_id.to_le_bytes());
        fixed[16..20].copy_from_slice(&scan_id.to_le_bytes());
        fixed[20..24].copy_from_slice(&vdev_id.to_le_bytes());
        fixed[24..28].copy_from_slice(&(self.tsf_us as u32).to_le_bytes());
        fixed[28..32].copy_from_slice(&1u32.to_le_bytes()); // pdev_id = WMI_PDEV_ID_1ST (1)
        Self::wmi_push_tlv(&mut tlvs, 0x024, &fixed);
        self.send_wmi_event(WMI_SCAN_EVENTID, &tlvs, read_mem, write_mem);
    }

    fn send_wmi_mgmt_rx(
        &mut self,
        freq_mhz: u16,
        rssi_dbm: i8,
        frame: &[u8],
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        self.tsf_us = self.tsf_us.wrapping_add(1_024);
        let chan = freq_mhz_to_chan(freq_mhz);
        let snr = (i32::from(rssi_dbm) + 96).clamp(10, 80) as u32;
        let phy_mode: u32 = if freq_mhz >= 5000 { 0 /* 11A */ } else { 1 /* 11G */ };

        // Exact `evt_attr_list(0x7001)` schema verified against `qca_cld3_peach_v2.ko`
        // (`extract_mgmt_rx_params_tlv`): 12 TLVs total!
        let mut tlvs = Vec::with_capacity(200 + frame.len());
        // TLV[0]: tag 0x02c (WMI_MGMT_RX_HDR), 0x48 (72B) total = 68B payload
        let mut hdr = [0u8; 68];
        hdr[0..4].copy_from_slice(&u32::from(chan).to_le_bytes()); // channel (+4)
        hdr[4..8].copy_from_slice(&snr.to_le_bytes()); // snr (+8)
        hdr[8..12].copy_from_slice(&6000u32.to_le_bytes()); // rate 6 Mbps (+12)
        hdr[12..16].copy_from_slice(&phy_mode.to_le_bytes()); // phy_mode (+16)
        hdr[16..20].copy_from_slice(&(frame.len() as u32).to_le_bytes()); // buf_len (+20)
        hdr[20..24].copy_from_slice(&0u32.to_le_bytes()); // status=OK (+24)
        hdr[24..28].copy_from_slice(&snr.to_le_bytes()); // rssi_ctl[0] (+28)
        hdr[28..32].copy_from_slice(&snr.to_le_bytes()); // rssi_ctl[1] (+32)
        hdr[44..48].copy_from_slice(&(i32::from(rssi_dbm) as u32).to_le_bytes()); // rssi (+48)
        hdr[52..56].copy_from_slice(&(self.tsf_us as u32).to_le_bytes()); // tsf_l32 (+56)
        hdr[60..64].copy_from_slice(&1u32.to_le_bytes()); // pdev_id = 1 (+64)
        hdr[64..68].copy_from_slice(&u32::from(freq_mhz).to_le_bytes()); // chanfreq (+68)
        Self::wmi_push_tlv(&mut tlvs, 0x02c, &hdr);
        // TLV[1]: tag 0x011 (ARRAY_BYTE bufp)
        Self::wmi_push_tlv(&mut tlvs, 0x011, frame);
        // TLV[2]: tag 0x012 (ARRAY_STRUCT, 0x14B), empty
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
        // TLV[3]: tag 0x3d2 (0x14B total = 16B payload)
        Self::wmi_push_tlv(&mut tlvs, 0x3d2, &[0u8; 16]);
        // TLV[4..11]: remaining optional empty arrays per evt_attr_list(0x7001)
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
        Self::wmi_push_tlv(&mut tlvs, 0x011, &[]);
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
        Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
        Self::wmi_push_tlv(&mut tlvs, 0x011, &[]);
        self.send_wmi_event(WMI_MGMT_RX_EVENTID, &tlvs, read_mem, write_mem);
    }

    fn handle_wmi_start_scan(
        &mut self,
        body: &[u8],
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        // WMI_START_SCAN_CMD_FIXED_PARAM (after 4B cmd_id + 4B TLV hdr):
        //   body[8..12] = scan_id, body[12..16] = scan_req_id, body[16..20] = vdev_id
        let scan_id = body.get(8..12).map(|b| u32::from_le_bytes(b.try_into().unwrap())).unwrap_or(1);
        let scan_req_id = body.get(12..16).map(|b| u32::from_le_bytes(b.try_into().unwrap())).unwrap_or(1);
        let vdev_id = body.get(16..20).map(|b| u32::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);

        self.send_wmi_scan_event(0x1, 0, 2412, scan_req_id, scan_id, vdev_id, read_mem, write_mem);

        let bss_list = match self.host_wifi.scan() {
            Ok(list) if !list.is_empty() => {
                self.cached_bss = list.clone();
                list
            }
            Ok(_) => self.cached_bss.clone(),
            Err(e) => {
                self.traces.push(format!("WMI SCAN host_wifi err: {e}"));
                self.cached_bss.clone()
            }
        };
        self.traces.push(format!(
            "WMI SCAN req={scan_req_id} id={scan_id} vdev={vdev_id} -> {} real APs",
            bss_list.len()
        ));

        let mut sent = 0usize;
        for bss in bss_list.iter() {
            if sent >= 20 {
                break;
            }
            if bss.ssid.is_empty()
                || bss.ssid.starts_with("\\x00")
                || bss.ssid.bytes().all(|b| b == 0)
                || bss.freq_mhz < 2412
            {
                continue;
            }
            let seq = self.mgmt_seq;
            self.mgmt_seq = self.mgmt_seq.wrapping_add(1);
            // Stock `qca_cld3_peach_v2.ko` performs host-side `wpa_supplicant` 4-way handshake
            // (no firmware PMK offload on initial connect), so expose bridged nearby APs as Open
            // to allow one-tap native association + DHCP over the host S25 live uplink.
            let mut bridged = bss.clone();
            bridged.security = HostWifiSecurity::Open;
            let frame = build_80211_beacon(&bridged, seq, self.tsf_us, false);
            self.send_wmi_mgmt_rx(bss.freq_mhz, bss.rssi_dbm, &frame, read_mem, write_mem);
            sent += 1;
        }

        self.send_wmi_scan_event(0x2, 0, 2412, scan_req_id, scan_id, vdev_id, read_mem, write_mem);
    }

    fn handle_wmi_mgmt_tx(
        &mut self,
        body: &[u8],
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        // WMI_MGMT_TX_SEND_CMDID (0x7008):
        //   TLV[0] (tag 0x1a6, 40B payload -> 44B total at body[4..48]):
        //     +4 (body[8..12]):  vdev_id
        //     +8 (body[12..16]): desc_id
        //     +12 (body[16..20]): chanfreq
        //     +24 (body[28..32]): buf_len
        //   TLV[1] (tag 0x011 at body[48..]): raw 802.11 management frame
        if body.len() < 48 {
            return;
        }
        let desc_id = u32::from_le_bytes(body[12..16].try_into().unwrap());
        let chanfreq = u32::from_le_bytes(body[16..20].try_into().unwrap()) as u16;
        let buf_len = u32::from_le_bytes(body[28..32].try_into().unwrap()) as usize;

        // Immediately send WMI_MGMT_TX_COMPLETION_EVENTID (0x7006) so host frees skb
        // evt_attr_list(0x7006): TLV[0] tag 0x1a7 (44B body), TLV[1] tag 0x012 (array)
        let mut comp_tlvs = Vec::with_capacity(64);
        let mut comp = [0u8; 44];
        comp[0..4].copy_from_slice(&desc_id.to_le_bytes());
        comp[4..8].copy_from_slice(&0u32.to_le_bytes()); // status = SUCCESS
        Self::wmi_push_tlv(&mut comp_tlvs, 0x1a7, &comp);
        Self::wmi_push_tlv(&mut comp_tlvs, 0x012, &[]);
        self.send_wmi_event(WMI_MGMT_TX_COMPLETION_EVENTID, &comp_tlvs, read_mem, write_mem);

        // Locate TLV[1] payload (after TLV[0])
        let tlv0_len = (u32::from_le_bytes(body[4..8].try_into().unwrap()) & 0xffff) as usize;
        let tlv1_off = 4 + 4 + ((tlv0_len + 3) & !3);
        if body.len() < tlv1_off + 4 {
            return;
        }
        let frame_start = tlv1_off + 4;
        let frame_end = (frame_start + buf_len).min(body.len());
        let frame = &body[frame_start..frame_end];
        if frame.len() < 24 {
            return;
        }

        let fc0 = frame[0];
        let subtype = (fc0 >> 4) & 0x0f;
        let da: [u8; 6] = frame[4..10].try_into().unwrap();
        let sa: [u8; 6] = frame[10..16].try_into().unwrap();
        let bssid: [u8; 6] = frame[16..22].try_into().unwrap();
        let freq = if chanfreq >= 2412 { chanfreq } else { self.connected_freq };

        self.traces.push(format!(
            "WMI MGMT_TX subtype={subtype:#x} len={} freq={freq} bssid={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            frame.len(), bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]
        ));

        match subtype {
            0x4 => {
                // Probe Request -> reply with Probe Response for matching cached APs
                let matches: Vec<HostWifiBss> = self
                    .cached_bss
                    .iter()
                    .filter(|b| bssid == [0xff; 6] || b.bssid == bssid || b.bssid == da)
                    .take(8)
                    .cloned()
                    .collect();
                for bss in matches {
                    let seq = self.mgmt_seq;
                    self.mgmt_seq = self.mgmt_seq.wrapping_add(1);
                    let mut bridged = bss.clone();
                    bridged.security = HostWifiSecurity::Open;
                    let mut resp = build_80211_beacon(&bridged, seq, self.tsf_us, true);
                    resp[4..10].copy_from_slice(&sa); // DA = requester STA MAC
                    self.send_wmi_mgmt_rx(bss.freq_mhz, bss.rssi_dbm, &resp, read_mem, write_mem);
                }
            }
            0xb => {
                // Authentication Request -> reply with Open System Auth Response (seq=2, status=0)
                let seq = self.mgmt_seq;
                self.mgmt_seq = self.mgmt_seq.wrapping_add(1);
                let mut resp = Vec::with_capacity(30);
                resp.extend_from_slice(&[0xb0, 0x00, 0x00, 0x00]); // FC=Auth, Dur=0
                resp.extend_from_slice(&sa); // DA = STA
                resp.extend_from_slice(&bssid); // SA = AP
                resp.extend_from_slice(&bssid); // BSSID = AP
                resp.extend_from_slice(&((seq << 4) as u16).to_le_bytes());
                resp.extend_from_slice(&0u16.to_le_bytes()); // Auth Algo = Open (0)
                resp.extend_from_slice(&2u16.to_le_bytes()); // Auth Seq = 2
                resp.extend_from_slice(&0u16.to_le_bytes()); // Status = SUCCESS (0)
                self.send_wmi_mgmt_rx(freq, -48, &resp, read_mem, write_mem);
            }
            0x0 | 0x2 => {
                // Assoc / Reassoc Request -> reply with Assoc Response (status=0, AID=1)
                let seq = self.mgmt_seq;
                self.mgmt_seq = self.mgmt_seq.wrapping_add(1);
                self.connected_bssid = Some(bssid);
                self.connected_freq = freq;
                if let Some(bss) = self.cached_bss.iter().find(|b| b.bssid == bssid) {
                    self.connected_ssid = bss.ssid.clone();
                }
                let mut resp = Vec::with_capacity(48);
                resp.extend_from_slice(&[if subtype == 0x2 { 0x30 } else { 0x10 }, 0x00, 0x00, 0x00]);
                resp.extend_from_slice(&sa);
                resp.extend_from_slice(&bssid);
                resp.extend_from_slice(&bssid);
                resp.extend_from_slice(&((seq << 4) as u16).to_le_bytes());
                resp.extend_from_slice(&0x0401u16.to_le_bytes()); // Capability: ESS | Short Slot
                resp.extend_from_slice(&0u16.to_le_bytes()); // Status = SUCCESS
                resp.extend_from_slice(&0xc001u16.to_le_bytes()); // AID = 1 (bits 15:14 = 11)
                // IE 1: Supported Rates
                resp.extend_from_slice(&[1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]);
                // IE 50: Extended Supported Rates
                resp.extend_from_slice(&[50, 4, 0x30, 0x48, 0x60, 0x6c]);
                self.send_wmi_mgmt_rx(freq, -48, &resp, read_mem, write_mem);
            }
            0xa | 0xc => {
                // Disassoc / Deauth
                self.connected_bssid = None;
                self.connected_ssid.clear();
            }
            _ => {}
        }
    }

    fn handle_wmi_link_stats_req(
        &mut self,
        body: &[u8],
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        // WMI_REQUEST_LINK_STATS_CMDID (0x16004):
        //   TLV[0] (tag 0x11e, 20B body):
        //     body[8..12]  = stats_id (param_id_mask: bit0=RADIO, bit1=IFACE, bit2=PEER)
        //     body[12..16] = request_id
        //     body[16..20] = vdev_id / config_param_id
        let mask = body
            .get(8..12)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .unwrap_or(0x7);
        let req_id = body
            .get(12..16)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .unwrap_or(0);
        let vdev_id = body
            .get(16..20)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .unwrap_or(0);
        let effective_mask = if mask == 0 { 0x7 } else { mask };
        let mask = effective_mask;

        // 1) WMI_RADIO_LINK_STATS_EVENTID (0x16004): TLV[0]=0x120(20B), TLV[1]=0x012(1*312B w/ 4B inner TLV hdr), TLV[2]=0x012(0B)
        if (mask & 0x1) != 0 {
            let mut tlvs = Vec::with_capacity(384);
            let mut fixed = [0u8; 20];
            fixed[0..4].copy_from_slice(&req_id.to_le_bytes()); // req_id (+4)
            fixed[4..8].copy_from_slice(&1u32.to_le_bytes()); // num_radio_rx_stats = 1 (+8)
            fixed[8..12].copy_from_slice(&0u32.to_le_bytes()); // num_radio_tx_stats = 0 (+12)
            fixed[12..16].copy_from_slice(&0u32.to_le_bytes()); // more_radio_events = 0 (+16)
            Self::wmi_push_tlv(&mut tlvs, 0x120, &fixed);
            let mut radio_elem = Vec::with_capacity(0x138);
            Self::wmi_push_tlv(&mut radio_elem, 0x123, &[0u8; 0x134]); // 4B hdr + 308B = 0x138B
            Self::wmi_push_tlv(&mut tlvs, 0x012, &radio_elem);
            Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
            self.send_wmi_event(WMI_RADIO_LINK_STATS_EVENTID, &tlvs, read_mem, write_mem);
        }

        // 2) WMI_IFACE_LINK_STATS_EVENTID (0x16002): TLV[0]=0x11f(12B), TLV[1]=0x012(1*116B w/ 4B inner TLV hdr), TLV[2..4]=0x012(0B)
        if (mask & 0x2) != 0 {
            let mut tlvs = Vec::with_capacity(180);
            let mut fixed = [0u8; 12];
            fixed[0..4].copy_from_slice(&req_id.to_le_bytes()); // req_id (+4)
            fixed[4..8].copy_from_slice(&vdev_id.to_le_bytes()); // vdev_id (+8)
            fixed[8..12].copy_from_slice(&0u32.to_le_bytes()); // num_tx_power_levels = 0 (+12)
            Self::wmi_push_tlv(&mut tlvs, 0x11f, &fixed);
            let mut iface_body = [0u8; 0x70]; // 4B hdr + 112B = 0x74B
            iface_body[0..4].copy_from_slice(&vdev_id.to_le_bytes());
            let mut iface_elem = Vec::with_capacity(0x74);
            Self::wmi_push_tlv(&mut iface_elem, 0x125, &iface_body);
            Self::wmi_push_tlv(&mut tlvs, 0x012, &iface_elem);
            Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
            Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
            Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
            self.send_wmi_event(WMI_IFACE_LINK_STATS_EVENTID, &tlvs, read_mem, write_mem);
        }

        // 3) WMI_PEER_LINK_STATS_EVENTID (0x16003): TLV[0]=0x121(20B), TLV[1]=0x012(1*24B w/ 4B inner TLV hdr), TLV[2]=0x012(0B)
        if (mask & 0x4) != 0 {
            let mut tlvs = Vec::with_capacity(96);
            let mut fixed = [0u8; 20];
            fixed[0..4].copy_from_slice(&req_id.to_le_bytes()); // req_id (+4)
            fixed[4..8].copy_from_slice(&0u32.to_le_bytes()); // num_peers = 0 (+8)
            fixed[8..12].copy_from_slice(&0u32.to_le_bytes()); // more_data = 0 (+12)
            fixed[16..20].copy_from_slice(&vdev_id.to_le_bytes()); // vdev_id (+20)
            Self::wmi_push_tlv(&mut tlvs, 0x121, &fixed);
            let mut peer_elem = Vec::with_capacity(0x18);
            Self::wmi_push_tlv(&mut peer_elem, 0x127, &[0u8; 0x14]); // 4B hdr + 20B = 0x18B
            Self::wmi_push_tlv(&mut tlvs, 0x012, &peer_elem);
            Self::wmi_push_tlv(&mut tlvs, 0x012, &[]);
            self.send_wmi_event(WMI_PEER_LINK_STATS_EVENTID, &tlvs, read_mem, write_mem);
        }
    }

    fn handle_htc_tx(
        &mut self,
        ce_id: u32,
        pkt: &[u8],
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        if pkt.len() < 8 {
            return;
        }
        let ep_id = pkt[0];
        let payload_len = u16::from_le_bytes([pkt[2], pkt[3]]) as usize;
        let body = &pkt[8..(8 + payload_len).min(pkt.len())];

        if ep_id == 0 && body.len() >= 2 {
            let msg_id = u16::from_le_bytes([body[0], body[1]]);
            match msg_id {
                HTC_MSG_CONNECT_SERVICE_ID if body.len() >= 4 => {
                    let svc_id = u16::from_le_bytes([body[2], body[3]]);
                    let assigned_ep = self.htc_next_ep;
                    self.htc_next_ep = self.htc_next_ep.saturating_add(1);
                    if svc_id == WMI_CONTROL_SVC {
                        self.wmi_ep_id = assigned_ep;
                    } else if svc_id == HTT_DATA_MSG_SVC {
                        self.htt_ep_id = assigned_ep;
                    }
                    self.traces.push(format!(
                        "HTC CONNECT_SERVICE ce={ce_id} svc={svc_id:#06x} -> ep={assigned_ep}"
                    ));
                    // 8B HTC header + 12B HTC_MSG_CONNECT_SERVICE_RESPONSE_ID
                    let mut resp = Vec::with_capacity(20);
                    resp.extend_from_slice(&[0x00, 0x00]);
                    resp.extend_from_slice(&12u16.to_le_bytes());
                    resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                    resp.extend_from_slice(&HTC_MSG_CONNECT_SERVICE_RESPONSE_ID.to_le_bytes());
                    resp.extend_from_slice(&svc_id.to_le_bytes());
                    resp.push(0); // HTC_SERVICE_SUCCESS
                    resp.push(assigned_ep);
                    resp.extend_from_slice(&2048u16.to_le_bytes()); // max_msg_size
                    resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                    if let Some(rx_ce) = self.htc_ctrl_rx_ce {
                        self.ce_enqueue_rx(rx_ce, resp);
                        self.ce_flush_rx(rx_ce, read_mem, write_mem);
                    }
                }
                HTC_MSG_SETUP_COMPLETE_ID | HTC_MSG_SETUP_COMPLETE_EX_ID => {
                    self.traces.push(format!(
                        "HTC SETUP_COMPLETE(msg={msg_id}) on ce={ce_id}, wmi_ep={}",
                        self.wmi_ep_id
                    ));
                    // Immediately push WMI_SERVICE_READY_EVENTID on WMI control endpoint
                    self.send_wmi_service_ready(read_mem, write_mem);
                }
                _ => {
                    self.traces.push(format!(
                        "HTC CTRL msg={msg_id:#x} len={} on ce={ce_id}",
                        body.len()
                    ));
                }
            }
        } else if ep_id == self.wmi_ep_id && body.len() >= 4 {
            let wmi_cmd = u32::from_le_bytes(body[0..4].try_into().unwrap()) & 0x00ff_ffff;
            self.handle_wmi_cmd(wmi_cmd, body, read_mem, write_mem);
        } else if ep_id == self.htt_ep_id && !body.is_empty() {
            let htt_ep = self.htt_ep_id;
            self.send_htc_credit_return(htt_ep, 1, read_mem, write_mem);
            let msg_type = body[0];
            if msg_type == 0x0b && body.len() >= 48 {
                // HTT_H2T_MSG_TYPE_SRING_SETUP (0x0b):
                //   +0:  [7:0]=0x0b, [15:8]=pdev_id, [23:16]=ring_type, [31:24]=ring_id
                //   +4:  ring_base_addr_lo
                //   +8:  ring_base_addr_hi
                //   +12: [15:0]=ring_size_dw, [24:16]=entry_size_dw
                //   +16: ring_head_off32_remote_addr_lo
                //   +20: ring_head_off32_remote_addr_hi
                //   +24: ring_tail_off32_remote_addr_lo
                //   +28: ring_tail_off32_remote_addr_hi
                let w0 = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let ring_type = (w0 >> 16) & 0xff;
                let _ring_id = (w0 >> 24) & 0xff;
                let base_lo = u32::from_le_bytes(body[4..8].try_into().unwrap());
                let base_hi = u32::from_le_bytes(body[8..12].try_into().unwrap());
                let sz_ent = u32::from_le_bytes(body[12..16].try_into().unwrap());
                let size_dw = sz_ent & 0xffff;
                let entry_dw = (sz_ent >> 16) & 0x1ff;
                let hp_lo = u32::from_le_bytes(body[16..20].try_into().unwrap());
                let hp_hi = u32::from_le_bytes(body[20..24].try_into().unwrap());
                let tp_lo = u32::from_le_bytes(body[24..28].try_into().unwrap());
                let tp_hi = u32::from_le_bytes(body[28..32].try_into().unwrap());
                // ring_type 5 = RXDMA_BUF (host refills RX buffers for REO2SW delivery)
                if ring_type == 5 && base_lo != 0 {
                    self.dp_rxdma_buf = DpSrngState {
                        base_lo,
                        base_hi,
                        size_dw,
                        entry_size_dw: entry_dw.max(2),
                        shadow_ptr_lo: tp_lo,
                        shadow_ptr_hi: tp_hi,
                        msi_data: 0,
                        enabled: true,
                        hp_dw: 0,
                        tp_dw: 0,
                    };
                    // Remember remote head-pointer GPA in `msi_data`? No, store HP GPA in `shadow_ptr`
                    // and keep `hp_lo/hp_hi` in soc_regs key for fast reads.
                    self.soc_regs.insert(0x00ff_0000, hp_lo);
                    self.soc_regs.insert(0x00ff_0004, hp_hi);
                    self.traces.push(format!(
                        "DP RXDMA_BUF armed: base={:#x} sz_dw={size_dw} ent_dw={entry_dw} hp_gpa={:#x} tp_gpa={:#x}",
                        self.dp_rxdma_buf.base_gpa(),
                        u64::from(hp_lo) | (u64::from(hp_hi & 0xff) << 32),
                        self.dp_rxdma_buf.shadow_gpa(),
                    ));
                }
            } else {
                self.traces.push(format!(
                    "HTT H2T msg_type={msg_type:#x} len={} ce={ce_id}",
                    body.len()
                ));
            }
        } else {
            self.traces.push(format!(
                "HTC TX ep={ep_id} len={} on ce={ce_id}",
                body.len()
            ));
        }
    }

    fn mhi_load_contexts(&mut self, read_mem: &dyn Fn(u64, &mut [u8]) -> bool) {
        let crcbap = self.reg_u64(MHI_CRCBAP_LO, MHI_CRCBAP_HI);
        let ecabap = self.reg_u64(MHI_ECABAP_LO, MHI_ECABAP_HI);
        let ccabap = self.reg_u64(MHI_CCABAP_LO, MHI_CCABAP_HI);

        // Load Command Ring Context (packed 64B: rsvd[12], rbase@+12, rlen@+20, rp@+28, wp@+36)
        if crcbap != 0 {
            let mut ctx = [0u8; 64];
            if read_mem(crcbap, &mut ctx) {
                self.cmd_ring = MhiRing {
                    rbase: u64::from_le_bytes(ctx[12..20].try_into().unwrap()),
                    rlen: u64::from_le_bytes(ctx[20..28].try_into().unwrap()),
                    rp: u64::from_le_bytes(ctx[28..36].try_into().unwrap()),
                    wp: u64::from_le_bytes(ctx[36..44].try_into().unwrap()),
                    erindex: 0,
                    msivec: 0,
                    running: true,
                };
            }
        }

        // Load up to 8 Event Ring Contexts from ECABAP (stride = 44 bytes, `__packed`)
        if ecabap != 0 {
            for er_id in 0..8u32 {
                let mut ctx = [0u8; 44];
                if !read_mem(ecabap + u64::from(er_id) * MHI_CTXT_STRIDE, &mut ctx) {
                    continue;
                }
                let ertype = u32::from_le_bytes(ctx[4..8].try_into().unwrap());
                let msivec = u32::from_le_bytes(ctx[8..12].try_into().unwrap());
                let rbase = u64::from_le_bytes(ctx[12..20].try_into().unwrap());
                let rlen = u64::from_le_bytes(ctx[20..28].try_into().unwrap());
                let rp = u64::from_le_bytes(ctx[28..36].try_into().unwrap());
                let wp = u64::from_le_bytes(ctx[36..44].try_into().unwrap());
                if rbase != 0 && rlen >= 16 && ertype != 0 {
                    self.event_rings.insert(
                        er_id,
                        MhiRing {
                            rbase,
                            rlen,
                            rp,
                            wp,
                            erindex: er_id,
                            msivec,
                            running: true,
                        },
                    );
                }
            }
        }

        self.traces.push(format!(
            "MHI ctx loaded: CCABAP={ccabap:#x} ECABAP={ecabap:#x} CRCBAP={crcbap:#x} cmd_rbase={:#x} ers={}",
            self.cmd_ring.rbase,
            self.event_rings.len()
        ));
    }

    fn post_mhi_event(
        &mut self,
        er_id: u32,
        ptr: u64,
        dword0: u32,
        dword1: u32,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        let ecabap = self.reg_u64(MHI_ECABAP_LO, MHI_ECABAP_HI);
        let Some(er) = self.event_rings.get_mut(&er_id) else {
            return;
        };
        if er.rbase == 0 || er.rlen < 16 {
            return;
        }
        let mut tre = [0u8; 16];
        tre[0..8].copy_from_slice(&ptr.to_le_bytes());
        tre[8..12].copy_from_slice(&dword0.to_le_bytes());
        tre[12..16].copy_from_slice(&dword1.to_le_bytes());
        let _ = write_mem(er.rp, &tre);
        er.rp = er.advance(er.rp);
        let new_rp = er.rp;
        let msivec = er.msivec as usize;
        // Update `er_ctxt->rp` (+28) in guest ECABAP so Linux `mhi_irq_handler` sees it
        if ecabap != 0 {
            let _ = write_mem(
                ecabap + u64::from(er_id) * MHI_CTXT_STRIDE + 28,
                &new_rp.to_le_bytes(),
            );
        }
        self.raise_msi(msivec);
    }

    fn process_mhi_cmd_ring(
        &mut self,
        new_wp: u64,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        if self.cmd_ring.rbase == 0 || self.cmd_ring.rlen < 16 {
            self.mhi_load_contexts(read_mem);
        }
        if self.cmd_ring.rbase == 0 || self.cmd_ring.rlen < 16 {
            return;
        }
        let ccabap = self.reg_u64(MHI_CCABAP_LO, MHI_CCABAP_HI);
        let crcbap = self.reg_u64(MHI_CRCBAP_LO, MHI_CRCBAP_HI);
        self.cmd_ring.wp = new_wp;

        let mut guard = 0usize;
        while self.cmd_ring.rp != self.cmd_ring.wp && guard < 64 {
            guard += 1;
            let tre_gpa = self.cmd_ring.rp;
            let mut tre = [0u8; 16];
            if !read_mem(tre_gpa, &mut tre) {
                break;
            }
            let dword1 = u32::from_le_bytes(tre[12..16].try_into().unwrap());
            let cmd_type = (dword1 >> 16) & 0xff;
            let ch_id = (dword1 >> 24) & 0xff;

            match cmd_type {
                MHI_CMD_START_CHAN => {
                    if ccabap != 0 {
                        let ch_ctx_gpa = ccabap + u64::from(ch_id) * MHI_CTXT_STRIDE;
                        let mut ctx = [0u8; 44];
                        if read_mem(ch_ctx_gpa, &mut ctx) {
                            let erindex = u32::from_le_bytes(ctx[8..12].try_into().unwrap());
                            let rbase = u64::from_le_bytes(ctx[12..20].try_into().unwrap());
                            let rlen = u64::from_le_bytes(ctx[20..28].try_into().unwrap());
                            let rp = u64::from_le_bytes(ctx[28..36].try_into().unwrap());
                            let wp = u64::from_le_bytes(ctx[36..44].try_into().unwrap());
                            // Mark chstate = RUNNING (2) in chcfg bits [7:0]
                            let mut chcfg = u32::from_le_bytes(ctx[0..4].try_into().unwrap());
                            chcfg = (chcfg & !0xff) | 2;
                            let _ = write_mem(ch_ctx_gpa, &chcfg.to_le_bytes());
                            self.chan_rings.insert(
                                ch_id,
                                MhiRing {
                                    rbase,
                                    rlen,
                                    rp,
                                    wp,
                                    erindex,
                                    msivec: 0,
                                    running: true,
                                },
                            );
                            self.traces.push(format!(
                                "MHI START_CHAN ch={ch_id} er={erindex} rbase={rbase:#x} rlen={rlen:#x}"
                            ));
                        }
                    }
                    if ch_id == MHI_CH_IPCR_IN && !self.qrtr_announced {
                        self.enqueue_qrtr_hello_and_wlfw();
                    }
                }
                MHI_CMD_RESET_CHAN | MHI_CMD_STOP_CHAN => {
                    if let Some(ch) = self.chan_rings.get_mut(&ch_id) {
                        ch.running = false;
                    }
                    self.traces
                        .push(format!("MHI CMD {cmd_type:#x} ch={ch_id}"));
                }
                _ => {
                    self.traces
                        .push(format!("MHI CMD unknown={cmd_type:#x} ch={ch_id}"));
                }
            }

            self.cmd_ring.rp = self.cmd_ring.advance(tre_gpa);
            if crcbap != 0 {
                let _ = write_mem(crcbap + 28, &self.cmd_ring.rp.to_le_bytes());
            }
            self.post_mhi_event(
                0,
                tre_gpa,
                MHI_EV_CC_SUCCESS << 24,
                MHI_PKT_TYPE_CMD_COMPLETE_EVENT << 16,
                write_mem,
            );
        }
    }

    fn process_mhi_channel_db(
        &mut self,
        ch_id: u32,
        new_wp: u64,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        let ccabap = self.reg_u64(MHI_CCABAP_LO, MHI_CCABAP_HI);
        if let Some(ch) = self.chan_rings.get_mut(&ch_id) {
            ch.wp = new_wp;
        } else {
            return;
        }

        if ch_id == MHI_CH_IPCR_OUT {
            // Host -> Device QRTR packets
            let mut guard = 0usize;
            while guard < 64 {
                guard += 1;
                let (tre_gpa, erindex, next_rp) = {
                    let Some(ch) = self.chan_rings.get(&ch_id) else {
                        break;
                    };
                    if ch.rp == ch.wp || ch.rbase == 0 || ch.rlen < 16 {
                        break;
                    }
                    (ch.rp, ch.erindex, ch.advance(ch.rp))
                };
                let mut tre = [0u8; 16];
                if !read_mem(tre_gpa, &mut tre) {
                    break;
                }
                let buf_gpa = u64::from_le_bytes(tre[0..8].try_into().unwrap());
                let dword0 = u32::from_le_bytes(tre[8..12].try_into().unwrap());
                let len = (dword0 & 0xffff) as usize;
                let mut payload = vec![0u8; len];
                if len > 0 {
                    let _ = read_mem(buf_gpa, &mut payload);
                }
                if let Some(ch) = self.chan_rings.get_mut(&ch_id) {
                    ch.rp = next_rp;
                }
                if ccabap != 0 {
                    let _ = write_mem(
                        ccabap + u64::from(ch_id) * MHI_CTXT_STRIDE + 28,
                        &next_rp.to_le_bytes(),
                    );
                }
                self.post_mhi_event(
                    erindex,
                    tre_gpa,
                    (MHI_EV_CC_EOT << 24) | (len as u32 & 0xffff),
                    (ch_id << 24) | (MHI_PKT_TYPE_TX_EVENT << 16),
                    write_mem,
                );
                self.handle_qrtr_packet(&payload);
            }
            self.flush_qrtr_in_ring(read_mem, write_mem);
        } else if ch_id == MHI_CH_IPCR_IN {
            // Host refilled RX buffers -> deliver any pending QRTR packets immediately
            self.flush_qrtr_in_ring(read_mem, write_mem);
        }
    }

    fn flush_qrtr_in_ring(
        &mut self,
        read_mem: &dyn Fn(u64, &mut [u8]) -> bool,
        write_mem: &dyn Fn(u64, &[u8]) -> bool,
    ) {
        let ccabap = self.reg_u64(MHI_CCABAP_LO, MHI_CCABAP_HI);
        while !self.qrtr_tx_queue.is_empty() {
            let (tre_gpa, erindex, next_rp) = {
                let Some(ch) = self.chan_rings.get(&MHI_CH_IPCR_IN) else {
                    break;
                };
                if !ch.running || ch.rp == ch.wp || ch.rbase == 0 || ch.rlen < 16 {
                    break;
                }
                (ch.rp, ch.erindex, ch.advance(ch.rp))
            };
            let mut tre = [0u8; 16];
            if !read_mem(tre_gpa, &mut tre) {
                break;
            }
            let buf_gpa = u64::from_le_bytes(tre[0..8].try_into().unwrap());
            let max_len = (u32::from_le_bytes(tre[8..12].try_into().unwrap()) & 0xffff) as usize;
            let pkt = self.qrtr_tx_queue.pop_front().unwrap();
            let xfer_len = pkt.len().min(max_len);
            if xfer_len > 0 {
                let _ = write_mem(buf_gpa, &pkt[..xfer_len]);
            }
            if let Some(ch) = self.chan_rings.get_mut(&MHI_CH_IPCR_IN) {
                ch.rp = next_rp;
            }
            if ccabap != 0 {
                let _ = write_mem(
                    ccabap + u64::from(MHI_CH_IPCR_IN) * MHI_CTXT_STRIDE + 28,
                    &next_rp.to_le_bytes(),
                );
            }
            self.post_mhi_event(
                erindex,
                tre_gpa,
                (MHI_EV_CC_EOT << 24) | (xfer_len as u32 & 0xffff),
                (MHI_CH_IPCR_IN << 24) | (MHI_PKT_TYPE_TX_EVENT << 16),
                write_mem,
            );
        }
    }

    fn enqueue_qrtr_hello_and_wlfw(&mut self) {
        self.qrtr_announced = true;
        let mut hello = [0u8; 20];
        hello[0..4].copy_from_slice(&QRTR_TYPE_HELLO.to_le_bytes());
        self.qrtr_tx_queue.push_back(encode_qrtr_v1(
            QRTR_TYPE_HELLO,
            QRTR_NODE_WCN,
            QRTR_PORT_CTRL,
            0,
            1,
            QRTR_PORT_CTRL,
            &hello,
        ));

        let mut ns = [0u8; 20];
        ns[0..4].copy_from_slice(&QRTR_TYPE_NEW_SERVER.to_le_bytes());
        ns[4..8].copy_from_slice(&QMI_SVC_WLFW.to_le_bytes());
        ns[8..12].copy_from_slice(&QMI_WLFW_VER_INST.to_le_bytes());
        ns[12..16].copy_from_slice(&QRTR_NODE_WCN.to_le_bytes());
        ns[16..20].copy_from_slice(&QRTR_PORT_WLFW.to_le_bytes());
        self.qrtr_tx_queue.push_back(encode_qrtr_v1(
            QRTR_TYPE_NEW_SERVER,
            QRTR_NODE_WCN,
            QRTR_PORT_CTRL,
            0,
            1,
            QRTR_PORT_CTRL,
            &ns,
        ));
        self.traces.push(format!(
            "QRTR-MHI queued HELLO + NEW_SERVER(wlfw svc={QMI_SVC_WLFW:#x} ver_inst={QMI_WLFW_VER_INST:#x})"
        ));
    }

    fn handle_qrtr_packet(&mut self, pkt: &[u8]) {
        if pkt.len() < 32 {
            return;
        }
        let ver = u32::from_le_bytes(pkt[0..4].try_into().unwrap());
        if ver != QRTR_PROTO_VER_1 {
            return;
        }
        let ptype = u32::from_le_bytes(pkt[4..8].try_into().unwrap());
        let src_node = u32::from_le_bytes(pkt[8..12].try_into().unwrap());
        let src_port = u32::from_le_bytes(pkt[12..16].try_into().unwrap());
        let confirm_rx = u32::from_le_bytes(pkt[16..20].try_into().unwrap());
        let size = u32::from_le_bytes(pkt[20..24].try_into().unwrap()) as usize;
        let dst_port = u32::from_le_bytes(pkt[28..32].try_into().unwrap());
        let payload = &pkt[32..(32 + size).min(pkt.len())];

        if ptype == QRTR_TYPE_HELLO {
            if !self.qrtr_announced {
                self.enqueue_qrtr_hello_and_wlfw();
            }
            return;
        }
        if ptype == QRTR_TYPE_DATA && confirm_rx != 0 {
            let mut rtx = [0u8; 20];
            rtx[0..4].copy_from_slice(&QRTR_TYPE_RESUME_TX.to_le_bytes());
            rtx[4..8].copy_from_slice(&QRTR_NODE_WCN.to_le_bytes());
            rtx[8..12].copy_from_slice(&dst_port.to_le_bytes());
            self.qrtr_tx_queue.push_back(encode_qrtr_v1(
                QRTR_TYPE_RESUME_TX,
                QRTR_NODE_WCN,
                QRTR_PORT_CTRL,
                0,
                src_node,
                QRTR_PORT_CTRL,
                &rtx,
            ));
        }
        if ptype == QRTR_TYPE_DATA && dst_port == QRTR_PORT_WLFW && payload.len() >= 7 {
            let ctl_flag = payload[0];
            let txn_id = u16::from_le_bytes([payload[1], payload[2]]);
            let msg_id = u16::from_le_bytes([payload[3], payload[4]]);
            if ctl_flag == 0x00 {
                self.handle_wlfw_qmi_req(src_node, src_port, txn_id, msg_id, &payload[7..]);
            }
        }
    }

    fn send_wlfw_qmi(&mut self, dst_node: u32, dst_port: u32, ctl_flag: u8, txn_id: u16, msg_id: u16, tlvs: &[u8]) {
        let mut qmi = Vec::with_capacity(7 + tlvs.len());
        qmi.push(ctl_flag);
        qmi.extend_from_slice(&txn_id.to_le_bytes());
        qmi.extend_from_slice(&msg_id.to_le_bytes());
        qmi.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
        qmi.extend_from_slice(tlvs);
        self.qrtr_tx_queue.push_back(encode_qrtr_v1(
            QRTR_TYPE_DATA,
            QRTR_NODE_WCN,
            QRTR_PORT_WLFW,
            0,
            dst_node,
            dst_port,
            &qmi,
        ));
    }

    fn handle_wlfw_qmi_req(
        &mut self,
        src_node: u32,
        src_port: u32,
        txn_id: u16,
        msg_id: u16,
        req_tlvs: &[u8],
    ) {
        self.traces.push(format!(
            "QMI wlfw REQ msg={msg_id:#06x} txn={txn_id} len={} from {src_node}:{src_port}",
            req_tlvs.len()
        ));
        // TLV 0x02: qmi_response_type_v01 { result = 0 (SUCCESS), error = 0 }
        let mut tlvs = vec![0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];

        match msg_id {
            0x0020 => {
                // QMI_WLFW_IND_REGISTER_REQ_V01 -> RESP OK + FW_MEM_READY_IND (0x0037)
                self.send_wlfw_qmi(src_node, src_port, 0x02, txn_id, msg_id, &tlvs);
                let seq = self.qmi_ind_seq;
                self.qmi_ind_seq = self.qmi_ind_seq.wrapping_add(1);
                self.send_wlfw_qmi(src_node, src_port, 0x04, seq, 0x0037, &[]);
                return;
            }
            0x0022 => {
                // QMI_WLFW_WLAN_MODE_REQ_V01: TLV 0x01 = mode (u32: 0=MISSION, 4=OFF)
                let mode = if req_tlvs.len() >= 7 && req_tlvs[0] == 0x01 {
                    u32::from_le_bytes(req_tlvs[3..7].try_into().unwrap())
                } else {
                    0
                };
                if mode == 4 {
                    // Cleanly reset HTC/WMI/CE/DP state on PSOC idle shutdown / Wi-Fi OFF
                    // while keeping MHI QRTR channels intact so the `mode=OFF` QMI response
                    // is delivered immediately (preventing a 10s QMI timeout before MHI RESET).
                    self.htc_ready_sent = false;
                    self.wmi_ready_sent = false;
                    self.htc_next_ep = 1;
                    self.wmi_ep_id = 0;
                    self.htt_ep_id = 0;
                    self.ce_rings.clear();
                    self.dp_tcl_rings.clear();
                    self.dp_wbm2sw_rings.clear();
                    self.dp_reo2sw_rings.clear();
                    self.dp_rxdma_buf = DpSrngState::default();
                    self.pending_dp_rx.clear();
                    self.pending_wbm_comp.clear();
                    self.active_data_peer = None;
                    self.connected_bssid = None;
                    self.reo_tp_writes = 0;
                    self.wbm_tp_writes = 0;
                    self.wlan_mode_started = false;
                    self.traces.push("QMI wlfw WLAN_MODE_REQ mode=OFF (reset HTC/WMI/CE/DP)".to_string());
                } else {
                    self.wlan_mode_started = true;
                    // Pre-warm host WCN7850 real-AP scan off the vCPU thread so results are
                    // ready instantaneously (<0.05ms) when Android issues WMI_START_SCAN_CMDID.
                    self.host_wifi.warm_scan_async();
                    self.traces.push(format!("QMI wlfw WLAN_MODE_REQ mode={mode} accepted (CE/SRNG active)"));
                }
                self.send_wlfw_qmi(src_node, src_port, 0x02, txn_id, msg_id, &tlvs);
                return;
            }
            0x0023 => {
                // QMI_WLFW_WLAN_CFG_REQ_V01: parse TLV 0x11 (tgt_cfg), 0x12 (svc_cfg), 0x17 (shadow_reg_v2)
                let mut off = 0usize;
                while off + 3 <= req_tlvs.len() {
                    let t = req_tlvs[off];
                    let l = u16::from_le_bytes([req_tlvs[off + 1], req_tlvs[off + 2]]) as usize;
                    off += 3;
                    if off + l > req_tlvs.len() {
                        break;
                    }
                    let d = &req_tlvs[off..off + l];
                    if t == 0x11 && l >= 1 {
                        let cnt = d[0] as usize;
                        let mut s = format!("WLAN_CFG pipes({cnt}):");
                        for i in 0..cnt {
                            let b = 1 + i * 20;
                            if b + 20 <= l {
                                let pipe = u32::from_le_bytes(d[b..b + 4].try_into().unwrap());
                                let dir = u32::from_le_bytes(d[b + 4..b + 8].try_into().unwrap());
                                let nent = u32::from_le_bytes(d[b + 8..b + 12].try_into().unwrap());
                                let nbyt = u32::from_le_bytes(d[b + 12..b + 16].try_into().unwrap());
                                s.push_str(&format!(" ce{pipe}(dir={dir},n={nent},sz={nbyt})"));
                            }
                        }
                        self.traces.push(s);
                    } else if t == 0x12 && l >= 1 {
                        let cnt = d[0] as usize;
                        let mut s = format!("WLAN_CFG svcs({cnt}):");
                        for i in 0..cnt {
                            let b = 1 + i * 12;
                            if b + 12 <= l {
                                let svc = u32::from_le_bytes(d[b..b + 4].try_into().unwrap());
                                let dir = u32::from_le_bytes(d[b + 4..b + 8].try_into().unwrap());
                                let pipe = u32::from_le_bytes(d[b + 8..b + 12].try_into().unwrap());
                                s.push_str(&format!(" svc={svc:#x}->ce{pipe}(dir={dir})"));
                            }
                        }
                        self.traces.push(s);
                    } else if t == 0x17 && l >= 1 {
                        let cnt = d[0] as usize;
                        self.shadow_v2.clear();
                        let mut s = format!("WLAN_CFG shadow_v2({cnt}):");
                        for i in 0..cnt {
                            let b = 1 + i * 4;
                            if b + 4 <= l {
                                let addr = u32::from_le_bytes(d[b..b + 4].try_into().unwrap());
                                self.shadow_v2.push(addr);
                                s.push_str(&format!(" [{i}]={addr:#x}"));
                            }
                        }
                        self.traces.push(s);
                    }
                    off += l;
                }
                self.send_wlfw_qmi(src_node, src_port, 0x02, txn_id, msg_id, &tlvs);
                return;
            }
            0x0024 => {
                // QMI_WLFW_CAP_REQ_V01 -> chip_info (0x10), board_info (0x11), soc_info (0x12), fw_ver (0x13)
                // TLV 0x10: chip_info { chip_id: u32 = 0x110e, chip_family: u32 = 0x4020 }
                tlvs.extend_from_slice(&[0x10, 0x08, 0x00]);
                tlvs.extend_from_slice(&0x0000_110eu32.to_le_bytes());
                tlvs.extend_from_slice(&0x0000_4020u32.to_le_bytes());
                // TLV 0x11: board_info { board_id: u32 = 0x0026 } (matches stock Xperia `bdwlan.e26`)
                tlvs.extend_from_slice(&[0x11, 0x04, 0x00]);
                tlvs.extend_from_slice(&0x0000_0026u32.to_le_bytes());
                // TLV 0x12: soc_info { soc_id: u32 = 0x4020_0200 }
                tlvs.extend_from_slice(&[0x12, 0x04, 0x00]);
                tlvs.extend_from_slice(&0x4020_0200u32.to_le_bytes());
                // TLV 0x13: fw_version_info { fw_version: u32, fw_build_timestamp: QMI_STRING(u8 len + bytes) }
                let ts = b"20260101000000";
                let tlv13_len = (4 + 1 + ts.len()) as u16;
                tlvs.push(0x13);
                tlvs.extend_from_slice(&tlv13_len.to_le_bytes());
                tlvs.extend_from_slice(&0x1002_0001u32.to_le_bytes());
                tlvs.push(ts.len() as u8);
                tlvs.extend_from_slice(ts);
            }
            0x0025 => {
                // QMI_WLFW_BDF_DOWNLOAD_REQ_V01 -> ACK each chunk with SUCCESS
                self.send_wlfw_qmi(src_node, src_port, 0x02, txn_id, msg_id, &tlvs);
                return;
            }
            0x003c => {
                // QMI_WLFW_M3_INFO_REQ_V01 -> RESP OK + FW_INIT_DONE_IND (0x0038)
                self.send_wlfw_qmi(src_node, src_port, 0x02, txn_id, msg_id, &tlvs);
                let seq = self.qmi_ind_seq;
                self.qmi_ind_seq = self.qmi_ind_seq.wrapping_add(1);
                self.send_wlfw_qmi(src_node, src_port, 0x04, seq, 0x0038, &[]);
                self.traces
                    .push("QMI wlfw sent FW_INIT_DONE_IND (0x0038)".to_string());
                return;
            }
            _ => {}
        }

        self.send_wlfw_qmi(src_node, src_port, 0x02, txn_id, msg_id, &tlvs);
    }
}

fn encode_qrtr_v1(
    ptype: u32,
    src_node: u32,
    src_port: u32,
    confirm_rx: u32,
    dst_node: u32,
    dst_port: u32,
    payload: &[u8],
) -> Vec<u8> {
    let aligned_len = (payload.len() + 3) & !3;
    let mut pkt = Vec::with_capacity(32 + aligned_len);
    pkt.extend_from_slice(&QRTR_PROTO_VER_1.to_le_bytes());
    pkt.extend_from_slice(&ptype.to_le_bytes());
    pkt.extend_from_slice(&src_node.to_le_bytes());
    pkt.extend_from_slice(&src_port.to_le_bytes());
    pkt.extend_from_slice(&confirm_rx.to_le_bytes());
    pkt.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    pkt.extend_from_slice(&dst_node.to_le_bytes());
    pkt.extend_from_slice(&dst_port.to_le_bytes());
    pkt.extend_from_slice(payload);
    pkt.resize(32 + aligned_len, 0);
    pkt
}

fn all_ones(width: AccessWidth) -> u64 {
    match width {
        AccessWidth::U8 => 0xff,
        AccessWidth::U16 => 0xffff,
        AccessWidth::U32 => 0xffff_ffff,
        AccessWidth::U64 => u64::MAX,
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn read_bytes_le(buf: &[u8], off: usize, width: AccessWidth) -> u64 {
    let n = match width {
        AccessWidth::U8 => 1,
        AccessWidth::U16 => 2,
        AccessWidth::U32 => 4,
        AccessWidth::U64 => 8,
    };
    if off + n > buf.len() {
        return 0;
    }
    let mut out = 0u64;
    for i in 0..n {
        out |= u64::from(buf[off + i]) << (i * 8);
    }
    out
}

fn write_bytes_le(buf: &mut [u8], off: usize, width: AccessWidth, value: u64) {
    let n = match width {
        AccessWidth::U8 => 1,
        AccessWidth::U16 => 2,
        AccessWidth::U32 => 4,
        AccessWidth::U64 => 8,
    };
    if off + n > buf.len() {
        return;
    }
    for i in 0..n {
        buf[off + i] = ((value >> (i * 8)) & 0xff) as u8;
    }
}

fn freq_mhz_to_chan(freq_mhz: u16) -> u8 {
    if freq_mhz == 2484 {
        14
    } else if (2412..=2472).contains(&freq_mhz) {
        ((freq_mhz - 2407) / 5) as u8
    } else if (5000..=5900).contains(&freq_mhz) {
        ((freq_mhz - 5000) / 5) as u8
    } else if (5955..=7115).contains(&freq_mhz) {
        ((freq_mhz - 5950) / 5) as u8
    } else {
        6
    }
}

fn build_80211_beacon(bss: &HostWifiBss, seq: u16, tsf_us: u64, probe_resp: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(128);
    // 24B IEEE 802.11 Management Header
    frame.push(if probe_resp { 0x50 } else { 0x80 }); // FC[0]: ProbeResp (0x50) / Beacon (0x80)
    frame.push(0x00); // FC[1]
    frame.extend_from_slice(&0u16.to_le_bytes()); // Duration
    frame.extend_from_slice(&[0xff; 6]); // DA = broadcast (overwritten for ProbeResp)
    frame.extend_from_slice(&bss.bssid); // SA = AP BSSID
    frame.extend_from_slice(&bss.bssid); // BSSID
    frame.extend_from_slice(&((seq << 4) as u16).to_le_bytes()); // Sequence Control
    // 12B Fixed Parameters
    frame.extend_from_slice(&tsf_us.to_le_bytes()); // Timestamp
    frame.extend_from_slice(&100u16.to_le_bytes()); // Beacon Interval = 100 TU
    let secured = !matches!(bss.security, HostWifiSecurity::Open);
    let cap: u16 = 0x0401 | if secured { 0x0010 } else { 0 }; // ESS | ShortSlot | optional Privacy
    frame.extend_from_slice(&cap.to_le_bytes());
    // IE 0: SSID
    let ssid_bytes = bss.ssid.as_bytes();
    let ssid_len = ssid_bytes.len().min(32);
    frame.push(0);
    frame.push(ssid_len as u8);
    frame.extend_from_slice(&ssid_bytes[..ssid_len]);
    // IE 1: Supported Rates (OFDM-only on 5 GHz, CCK+OFDM on 2.4 GHz)
    if bss.freq_mhz >= 5000 {
        frame.extend_from_slice(&[1, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]);
    } else {
        frame.extend_from_slice(&[1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]);
        // IE 3: DS Parameter Set (2.4 GHz channel)
        let chan = freq_mhz_to_chan(bss.freq_mhz);
        frame.extend_from_slice(&[3, 1, chan]);
        // IE 50: Extended Supported Rates
        frame.extend_from_slice(&[50, 4, 0x30, 0x48, 0x60, 0x6c]);
    }
    // IE 45: HT Capabilities (26B, basic 802.11n MCS 0..15)
    let mut ht = [0u8; 26];
    ht[0..2].copy_from_slice(&0x01efu16.to_le_bytes());
    ht[2] = 0x17; // A-MPDU params
    ht[3] = 0xff; // MCS 0..7
    ht[4] = 0xff; // MCS 8..15
    frame.push(45);
    frame.push(26);
    frame.extend_from_slice(&ht);
    // IE 48: RSN IE (if WPA2/WPA3)
    match bss.security {
        HostWifiSecurity::Open => {}
        HostWifiSecurity::Wpa2Psk => {
            frame.extend_from_slice(&[
                48, 20, 0x01, 0x00, // Version = 1
                0x00, 0x0f, 0xac, 0x04, // Group cipher: CCMP
                0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, // Pairwise cipher: CCMP
                0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, // AKM: PSK
                0x0c, 0x00, // RSN caps
            ]);
        }
        HostWifiSecurity::Wpa3Sae => {
            frame.extend_from_slice(&[
                48, 20, 0x01, 0x00,
                0x00, 0x0f, 0xac, 0x04,
                0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
                0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, // AKM: SAE
                0xcc, 0x00, // RSN caps: MFP required + capable
            ]);
        }
        HostWifiSecurity::Wpa2Wpa3Transition => {
            frame.extend_from_slice(&[
                48, 24, 0x01, 0x00,
                0x00, 0x0f, 0xac, 0x04,
                0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
                0x02, 0x00,
                0x00, 0x0f, 0xac, 0x02, // PSK
                0x00, 0x0f, 0xac, 0x08, // SAE
                0x8c, 0x00, // RSN caps: MFP capable
            ]);
        }
    }
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_port_and_wcn7851_ep_enumerate_cleanly() {
        let mut dev = Sm8750WlanPeach::new([0x20, 0x54, 0x76, 0xaa, 0xbb, 0xcd]);
        // Root Port vendor/device + ELBI link up
        assert_eq!(
            dev.read(WlanMmioRegion::DmCore, 0x00, AccessWidth::U32),
            0x0113_17cb
        );
        assert_ne!(
            dev.read(WlanMmioRegion::DmCore, ELBI_SYS_STTS_OFF, AccessWidth::U32) & 0x400,
            0
        );
        // PHY status bit 6 clear (ready) and PARF LTSSM L0
        assert_eq!(
            dev.read(WlanMmioRegion::Phy, 0x414, AccessWidth::U32) & (1 << 6),
            0
        );
        assert_eq!(
            dev.read(WlanMmioRegion::Parf, PARF_LTSSM, AccessWidth::U32) & 0x1f,
            0x11
        );

        // Endpoint 0000:01:00.0 = WCN7851 (17cb:110e)
        dev.write(WlanMmioRegion::Iatu, IATU_LWR_TARGET_ADDR, AccessWidth::U32, 0x0100_0000);
        assert_eq!(
            dev.read(WlanMmioRegion::Conf, 0x00, AccessWidth::U32),
            0x110e_17cb
        );
        // Non-zero device on bus 1 returns 0xffff_ffff (no phantom devices)
        dev.write(WlanMmioRegion::Iatu, IATU_LWR_TARGET_ADDR, AccessWidth::U32, 0x0108_0000);
        assert_eq!(
            dev.read(WlanMmioRegion::Conf, 0x00, AccessWidth::U32),
            0xffff_ffff
        );

        // BAR0 size probe returns 2 MiB 64-bit MEM mask
        dev.write(WlanMmioRegion::Iatu, IATU_LWR_TARGET_ADDR, AccessWidth::U32, 0x0100_0000);
        dev.write(WlanMmioRegion::Conf, 0x10, AccessWidth::U32, 0xffff_ffff);
        assert_eq!(
            dev.read(WlanMmioRegion::Conf, 0x10, AccessWidth::U32),
            0xffe0_0004
        );
        dev.write(WlanMmioRegion::Conf, 0x10, AccessWidth::U32, SM8750_PCIE0_BAR0_BASE);
        assert_eq!(
            dev.read(WlanMmioRegion::Conf, 0x10, AccessWidth::U32),
            (SM8750_PCIE0_BAR0_BASE | 0x04)
        );
    }

    #[test]
    fn bar0_mhi_and_msi_gate_work() {
        let mut dev = Sm8750WlanPeach::new([0x20, 0x54, 0x76, 0xaa, 0xbb, 0xcd]);
        // MHIVER = 1.0 (at BAR0+0x08), BHI_EXECENV = AMSS (3, at BAR0+0x128), SOC_HW_VER = Peach v2 (0x224)
        assert_eq!(
            dev.read(WlanMmioRegion::Bar0, 0x08, AccessWidth::U32),
            0x0100_0000
        );
        assert_eq!(
            dev.read(WlanMmioRegion::Bar0, 0x128, AccessWidth::U32),
            0x0000_0002
        );
        assert_eq!(
            dev.read(WlanMmioRegion::Bar0, 0x224, AccessWidth::U32),
            0x4020_0200
        );
        // MSI gated until MSI Enable bit set in EP config 0x52
        dev.raise_msi(2);
        assert_eq!(dev.take_pending_msi_mask(), 0);
        dev.write(WlanMmioRegion::Conf, 0x52, AccessWidth::U16, 0x008b);
        dev.raise_msi(2);
        assert_eq!(dev.take_pending_msi_mask(), 1 << 2);
        assert_eq!(dev.take_pending_msi_mask(), 0);
    }

    #[test]
    fn wbm2sw_rbm5_mapping_and_tx_msdu_extension_sg_assembly() {
        let mut dev = Sm8750WlanPeach::new([0x20, 0x54, 0x76, 0xaa, 0xbb, 0xcd]);
        // Enable MSI with base_data=0x70
        dev.write(WlanMmioRegion::Conf, 0x52, AccessWidth::U16, 0x008b);
        dev.write(WlanMmioRegion::Conf, 0x5c, AccessWidth::U16, 0x0070);

        let ram = std::cell::RefCell::new(vec![0u8; 0x20000]);
        let read_mem = |gpa: u64, dst: &mut [u8]| -> bool {
            let r = ram.borrow();
            let off = gpa as usize;
            if off + dst.len() > r.len() {
                return false;
            }
            dst.copy_from_slice(&r[off..off + dst.len()]);
            true
        };
        let write_mem = |gpa: u64, src: &[u8]| -> bool {
            let mut r = ram.borrow_mut();
            let off = gpa as usize;
            if off + src.len() > r.len() {
                return false;
            }
            r[off..off + src.len()].copy_from_slice(src);
            true
        };

        // Configure TCL_DATA[0] at GPA 0x1000 (size=32 dw = 4 entries)
        dev.write_soc_reg(DP_TCL_CFG_BASE, 0x1000, &read_mem, &write_mem);
        dev.write_soc_reg(DP_TCL_CFG_BASE + 0x04, 32 << 8, &read_mem, &write_mem);
        dev.write_soc_reg(DP_TCL_CFG_BASE + 0x10, 0x40, &read_mem, &write_mem);

        // Configure WBM2SW[0] (RBM 5 = SW0_BM) at GPA 0x2000 (size=16 dw = 2 entries, msi=0x71)
        // and WBM2SW[2] (RBM 7 = SW2_BM) at GPA 0x3000 (size=16 dw = 2 entries, msi=0x72)
        for &(idx, base, msi) in &[(0u32, 0x2000u32, 0x71u32), (2u32, 0x3000u32, 0x72u32)] {
            let cfg = DP_WBM2SW_CFG_BASE + idx * DP_SRNG_CFG_STRIDE;
            dev.write_soc_reg(cfg, base, &read_mem, &write_mem);
            dev.write_soc_reg(cfg + 0x04, 16 << 8, &read_mem, &write_mem);
            dev.write_soc_reg(cfg + 0x10, 0x40, &read_mem, &write_mem);
            dev.write_soc_reg(cfg + 0x50, msi, &read_mem, &write_mem);
        }

        // Build a 2-fragment `tx_msdu_extension` descriptor at GPA 0x4000 (14B Eth header + 28B ARP)
        let mut ext = [0u8; 72];
        let frag0_gpa: u32 = 0x5000;
        let frag1_gpa: u32 = 0x5100;
        ext[24..28].copy_from_slice(&frag0_gpa.to_le_bytes());
        ext[28..32].copy_from_slice(&(14u32 << 16).to_le_bytes());
        ext[32..36].copy_from_slice(&frag1_gpa.to_le_bytes());
        ext[36..40].copy_from_slice(&(28u32 << 16).to_le_bytes());
        assert!(write_mem(0x4000, &ext));

        let mut eth_hdr = [0u8; 14];
        eth_hdr[0..6].copy_from_slice(&[0xff; 6]);
        eth_hdr[6..12].copy_from_slice(&[0x20, 0x54, 0x76, 0xaa, 0xbb, 0xcd]);
        eth_hdr[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert!(write_mem(u64::from(frag0_gpa), &eth_hdr));
        assert!(write_mem(u64::from(frag1_gpa), &[0u8; 28]));

        // Enqueue two descriptors into TCL_DATA[0] both targeting RBM=5 (SW0_BM -> WBM2SW[0]):
        // WBM2SW[0] has only 2 slots (1 usable before hp+ent==tp), so the 2nd must queue in
        // `pending_wbm_comp` until guest advances WBM2SW[0] TP.
        let mut d0 = [0u8; 32];
        d0[0..4].copy_from_slice(&0x4000u32.to_le_bytes());
        d0[4..8].copy_from_slice(&((5u32 << 8) | (0x123u32 << 12)).to_le_bytes()); // comp=5 (SW0_BM)
        d0[8..12].copy_from_slice(&0x02u32.to_le_bytes()); // is_ext_desc = true
        d0[16..20].copy_from_slice(&42u32.to_le_bytes());
        assert!(write_mem(0x1000, &d0));

        let mut d1 = d0;
        d1[4..8].copy_from_slice(&((5u32 << 8) | (0x456u32 << 12)).to_le_bytes());
        assert!(write_mem(0x1020, &d1));

        // Ring TCL_DATA[0] HP = 16 dw (2 descriptors)
        dev.write_soc_reg(DP_TCL_DB_BASE, 16, &read_mem, &write_mem);
        assert_eq!(dev.dp_tx_frames, 2);
        // Must have routed comp=5 to WBM2SW[0] (MSI 0x71 -> vec 1), NOT WBM2SW[1]
        assert_eq!(dev.take_pending_msi_mask(), 1 << 1);
        assert_eq!(dev.dp_wbm2sw_rings[&0].hp_dw, 8);
        assert_eq!(dev.pending_wbm_comp.len(), 1);
        // Verify release descriptor word 2 == 0 (`HAL_WBM_REL_SRC_MODULE_TQM` + `FRAME_ACKED`)
        let mut rel0 = [0u8; 32];
        assert!(read_mem(0x2000, &mut rel0));
        assert_eq!(u32::from_le_bytes(rel0[8..12].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(rel0[4..8].try_into().unwrap()),
            (5u32 << 8) | (0x123u32 << 12)
        );

        // Guest drains WBM2SW[0] TP = 8 -> backlog flushes 2nd completion and re-raises MSI vec 1
        dev.write_soc_reg(DP_WBM2SW_DB_BASE + 4, 8, &read_mem, &write_mem);
        assert!(dev.pending_wbm_comp.is_empty());
        assert_eq!(dev.dp_wbm2sw_rings[&0].hp_dw, 0);
        assert_eq!(dev.take_pending_msi_mask(), 1 << 1);
    }

    #[test]
    fn mhi_reset_transitions_to_ready_cleanly() {
        let mut dev = Sm8750WlanPeach::new([0x20, 0x54, 0x76, 0xaa, 0xbb, 0xcd]);
        let read_mem = |_gpa: u64, _dst: &mut [u8]| -> bool { true };
        let write_mem = |_gpa: u64, _src: &[u8]| -> bool { true };
        dev.write_bar0(MHI_CTRL_REG, AccessWidth::U32, 0x02, &read_mem, &write_mem);
        assert_eq!(dev.mhi_state, MHI_STATE_READY);
        assert_eq!(
            dev.read_bar0(MHI_STATUS_REG, AccessWidth::U32) as u32,
            (MHI_STATE_READY << 8) | 0x0001
        );
    }
}
