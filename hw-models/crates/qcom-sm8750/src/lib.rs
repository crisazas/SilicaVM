// SPDX-License-Identifier: GPL-3.0-only

//! Phase-1 Qualcomm Snapdragon 8 Elite (`SM8750`) MMIO and SMC device models.
//!
//! Shared across all `qcom-sm8750` guests (Sony Xperia 1 VII, Samsung Galaxy S25,
//! Samsung Galaxy S25 Ultra, etc.).

pub mod bt_hci;
pub mod cmd_db;
pub mod geni_i2c;
pub mod host_audio;
pub mod host_buttons;
pub mod host_sensors;
pub mod host_touch;
pub mod host_wifi;
pub mod ipcc_glink;
pub mod keymint_crypto;
pub mod keymint_ta;
pub mod llcc;
pub mod mdss_sde;
pub mod mink_qtee;
pub mod net_nat;
pub mod net_tap;
pub mod qsee_smc;
pub mod rpmh;
pub mod smem;
pub mod smmu_v500;
pub mod tcsr_mutex;
pub mod thermal;
pub mod uart;
pub mod ufs_ice;
pub mod ufs_phy;
pub mod wlan_peach;
pub mod xhci_net;

pub use bt_hci::{
    BtUartDmaOp, QcaPeachHciEngine, Sm8750BtGeniUart, SM8750_BT_UART_BASE, SM8750_BT_UART_SIZE,
};

pub use cmd_db::{build_sm8750_cmd_db_image, SM8750_CMD_DB_GUEST_ADDR, SM8750_CMD_DB_SIZE};
pub use geni_i2c::{
    mxt_crc24, AtmelMxtTouch, GeniDmaOp, Sm8750GeniI2c, Sm8750QupWrapper, TouchEventKind,
    ATMEL_MXT_I2C_ADDR, SM8750_GENI_I2C0_BASE, SM8750_GENI_I2C0_SIZE, SM8750_QUPV3_1_BASE,
    SM8750_QUPV3_1_SIZE,
};
pub use host_audio::{CaptureRequest, HapticPulse, HostAudioBridge, PlaybackSubmission};
pub use host_buttons::{spawn_host_button_bridge, HostButton};
pub use host_sensors::{HostSensorBridge, HostSensorSample};
pub use host_touch::{discover_host_touchscreen, spawn_host_touch_bridge, wake_host_touchscreen};
pub use host_wifi::{
    DhcpLease, HostWifiAuth, HostWifiBridge, HostWifiBss, HostWifiSecurity, HostWifiStatus,
};
pub use ipcc_glink::{
    build_gpr_packet, build_gpr_rd_done_v2, build_gpr_wr_done_v2, GlinkQrtrSensorHub,
    GprAudioEvent, SensorSubCommand, Sm8750Ipcc, IPCC_CLIENT_LPASS, IPCC_SIGNAL_GLINK,
    SM8750_IPCC_BASE, SM8750_IPCC_SIZE,
};
pub use keymint_ta::{KeyMintConfig, Sm8750KeyMintTa};
pub use llcc::{Sm8750Llcc, SM8750_LLCC_BASES, SM8750_LLCC_WINDOW_SIZE};
pub use mdss_sde::{
    CommittedFrame, MdssIrqBankState, Sm8750MdssSde, SM8750_DPU_HW_VERSION,
    SM8750_DSI_CTRL_HW_VERSION, SM8750_MDSS_BASE, SM8750_MDSS_SIZE,
};
pub use mink_qtee::{MinkInvokeTrace, Sm8750MinkQtee};
pub use qsee_smc::{
    IceSlotState, ShmBridgeEntry, Sm8750QseeSmc, Sm8750SmcMailboxBank, Sm8750SmcMailboxMmio,
    GENI_SMC_MAILBOX_OFFSET, SM8750_SMC_MAILBOX_BASE, SM8750_SMC_MAILBOX_SIZE,
};
pub use rpmh::Sm8750RpmhStub;
pub use smem::{
    build_sm8750_smem_image, SM8750_ADSP_GLINK_DESC_PA, SM8750_ADSP_GLINK_RX_FIFO_PA,
    SM8750_ADSP_GLINK_TX_FIFO_PA, SM8750_SMEM_GUEST_ADDR, SM8750_SMEM_SIZE,
    SMEM_ADSP_GLINK_FIFO_SIZE,
};
pub use smmu_v500::{
    Sm8750SmmuV500, SmmuContextState, SmmuSharedState, SMMU_NUM_CONTEXT_BANKS,
    SM8750_APPS_SMMU_BASE, SM8750_APPS_SMMU_SIZE, SM8750_KGSL_SMMU_BASE, SM8750_KGSL_SMMU_SIZE,
};
pub use tcsr_mutex::{Sm8750TcsrMutex, SM8750_TCSR_MUTEX_BASE, SM8750_TCSR_MUTEX_SIZE};
pub use thermal::Sm8750ThermalStub;
pub use uart::Sm8750GeniUart;
pub use ufs_ice::{Sm8750IceEngine, Sm8750UfsIceStub, UfsLun};
pub use net_nat::{UserspaceNatGateway, GATEWAY_IP, GATEWAY_MAC, GUEST_IP};
pub use net_tap::{HostTapBackend, TAP_GATEWAY_IP, TAP_GATEWAY_MAC, TAP_GUEST_IP};
pub use ufs_phy::{Sm8750UfsPhyStub, SM8750_UFS_PHY_MMIO_BASE};
pub use wlan_peach::{
    Sm8750WlanPeach, WlanMmioRegion, SM8750_PCIE0_BAR0_BASE, SM8750_PCIE0_BAR0_SIZE,
    SM8750_PCIE0_CONF_BASE, SM8750_PCIE0_CONF_SIZE, SM8750_PCIE0_DMCORE_BASE,
    SM8750_PCIE0_DMCORE_SIZE, SM8750_PCIE0_IATU_BASE, SM8750_PCIE0_IATU_SIZE,
    SM8750_PCIE0_MSI_DOORBELL_ADDR, SM8750_PCIE0_MSI_VECTORS, SM8750_PCIE0_PARF_BASE,
    SM8750_PCIE0_PARF_SIZE, SM8750_PCIE0_PHY_BASE, SM8750_PCIE0_PHY_SIZE,
    SM8750_PCIE0_CRM_BASE, SM8750_PCIE0_CRM_SIZE, SM8750_PCIE0_SM_BASE, SM8750_PCIE0_SM_SIZE,
};
pub use xhci_net::{Sm8750XhciNet, SM8750_XHCI_BASE, SM8750_XHCI_SIZE};
