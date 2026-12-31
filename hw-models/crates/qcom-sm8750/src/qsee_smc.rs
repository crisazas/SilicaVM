// SPDX-License-Identifier: GPL-3.0-only

//! ARM SMCCC and Qualcomm QSEE/SCM trap handler for SM8750 stock kernels.
//! Answers stock `qcom_scm` probes cleanly inside the VMM without leaking into host EL3.

use core_bus::{SmcHandler, SmcResult};

const SMCCC_VERSION: u32 = 0x8000_0000;
const SMCCC_ARCH_FEATURES: u32 = 0x8000_0001;

// Qualcomm SIP service range: 0x0200_0000 .. 0x02ff_ffff and 0x4200_0000 .. 0x42ff_ffff
const QCOM_SCM_INFO_IS_CALL_AVAIL: u32 = 0x0200_0601;
const QCOM_SCM_INFO_GET_FEAT_VERSION: u32 = 0x0200_0603;

pub struct Sm8750QseeSmc {
    /// Emulated TrustZone feature version returned to `qcom_scm`.
    tz_feature_version: u64,
}

impl Default for Sm8750QseeSmc {
    fn default() -> Self {
        Self {
            tz_feature_version: 0x0004_0000,
        }
    }
}

impl SmcHandler for Sm8750QseeSmc {
    fn handles_fid(&self, fid: u32) -> bool {
        if fid == SMCCC_VERSION || fid == SMCCC_ARCH_FEATURES {
            return true;
        }
        let service = (fid >> 24) & 0x3f;
        service == 0x02
    }

    fn handle_smc(&mut self, args: [u64; 8]) -> SmcResult {
        let fid = args[0] as u32;
        match fid {
            SMCCC_VERSION => SmcResult {
                x0: 0x0001_0004, // SMCCC v1.4
                x1: 0,
                x2: 0,
                x3: 0,
            },
            SMCCC_ARCH_FEATURES => SmcResult {
                x0: 0,
                x1: 0,
                x2: 0,
                x3: 0,
            },
            // Standard Qualcomm SIP calls (masking SMC64/fast bits)
            f if (f & 0x03ff_ffff) == QCOM_SCM_INFO_IS_CALL_AVAIL => SmcResult {
                x0: 0, // Success
                x1: 1, // Call available
                x2: 0,
                x3: 0,
            },
            f if (f & 0x03ff_ffff) == QCOM_SCM_INFO_GET_FEAT_VERSION => SmcResult {
                x0: 0,
                x1: self.tz_feature_version,
                x2: 0,
                x3: 0,
            },
            _ => SmcResult {
                x0: 0, // Benign success stub for Phase-1 bring-up
                x1: 0,
                x2: 0,
                x3: 0,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responds_to_smccc_and_qcom_scm_probes() {
        let mut smc = Sm8750QseeSmc::default();
        assert!(smc.handles_fid(SMCCC_VERSION));
        assert!(smc.handles_fid(0x4200_0601));

        let ver = smc.handle_smc([u64::from(SMCCC_VERSION), 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(ver.x0, 0x0001_0004);

        let avail = smc.handle_smc([0x4200_0601, 0x1, 0x4200_0205, 0, 0, 0, 0, 0]);
        assert_eq!(avail.x0, 0);
        assert_eq!(avail.x1, 1);
    }
}
