// SPDX-License-Identifier: GPL-3.0-only

//! Security, hardware attestation, and per-instance synthetic identity models for `SilicaVM`.
//!
//! Zero keyboxes, OEM certificates, or secrets are stored in this crate. All
//! attestation credentials are loaded exclusively at runtime from user-provided
//! gitignored files or proxied through a locked-bootloader host bridge.

pub mod identity;
pub mod keybox;
pub mod strongbox;

pub use identity::{parse_mac, validate_hex, validate_imei, validate_serial, IdentityOverrides, SyntheticIdentity};
pub use keybox::{KeyboxAlgorithm, KeyboxEntry, ParsedKeybox};
pub use strongbox::{
    encode_svsb_v2_response, AttestationRequest, AttestationResponse, EmuKeyboxStrongBox,
    HostBridgeStrongBox, HostKeyGenRequest, HostKeyGenResponse, HostProbeInfo, HostSignRequest,
    RootOfTrust, StrongBoxProvider, VerifiedBootState, HOST_STRONGBOX_MAGIC,
    HOST_STRONGBOX_VERSION, HOST_STRONGBOX_VERSION_V2, SVSB_FLAG_HAS_CREATION_DATETIME,
    SVSB_FLAG_NO_AUTH_REQUIRED, SVSB_OP_DELETE_KEY, SVSB_OP_GENERATE_ATTESTED_KEY, SVSB_OP_PROBE,
    SVSB_OP_SIGN,
};
