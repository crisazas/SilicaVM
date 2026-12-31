// SPDX-License-Identifier: GPL-3.0-only

//! Phase-1 Qualcomm Snapdragon 8 Elite (`SM8750`) MMIO and SMC device models.
//!
//! Shared across all `qcom-sm8750` guests (Sony Xperia 1 VII, Samsung Galaxy S25,
//! Samsung Galaxy S25 Ultra, etc.).

pub mod keymint_ta;
pub mod mink_qtee;
pub mod qsee_smc;
pub mod rpmh;
pub mod smem;
pub mod tcsr_mutex;
pub mod thermal;
pub mod uart;
pub mod ufs_ice;
pub mod ufs_phy;

pub use keymint_ta::Sm8750KeyMintTa;
pub use mink_qtee::{MinkInvokeTrace, Sm8750MinkQtee};
pub use qsee_smc::{
    IceSlotState, ShmBridgeEntry, Sm8750QseeSmc, Sm8750SmcMailboxBank, Sm8750SmcMailboxMmio,
    GENI_SMC_MAILBOX_OFFSET, SM8750_SMC_MAILBOX_BASE, SM8750_SMC_MAILBOX_SIZE,
};
pub use rpmh::Sm8750RpmhStub;
pub use smem::{build_sm8750_smem_image, SM8750_SMEM_GUEST_ADDR, SM8750_SMEM_SIZE};
pub use tcsr_mutex::{Sm8750TcsrMutex, SM8750_TCSR_MUTEX_BASE, SM8750_TCSR_MUTEX_SIZE};
pub use thermal::Sm8750ThermalStub;
pub use uart::Sm8750GeniUart;
pub use ufs_ice::{Sm8750IceEngine, Sm8750UfsIceStub, UfsLun};
pub use ufs_phy::{Sm8750UfsPhyStub, SM8750_UFS_PHY_MMIO_BASE};
