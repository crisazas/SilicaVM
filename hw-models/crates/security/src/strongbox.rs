// SPDX-License-Identifier: GPL-3.0-only

//! Pluggable StrongBox / KeyMint provider abstraction for `SilicaVM`.
//!
//! Supports two runtime attestation modes:
//!   - `EmuKeyboxStrongBox`: Software-emulated StrongBox backed by a local
//!     user-provided keybox (required for cross-OEM guests such as Sony Xperia
//!     on a Samsung host, or multi-instance synthetic identities).
//!   - `HostBridgeStrongBox`: Proxies KeyMint attestation to the physical
//!     locked-bootloader host StrongBox when host and guest share model/build.

use core_bus::StrongBoxMode;

use crate::keybox::{KeyboxAlgorithm, ParsedKeybox};

/// KeyMint RootOfTrust Verified Boot state (matches Android KeyMint AIDL spec).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VerifiedBootState {
    Verified = 0, // Green
    SelfSigned = 1,
    Unverified = 2,
    Failed = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootOfTrust {
    pub verified_boot_key: [u8; 32],
    pub device_locked: bool,
    pub verified_boot_state: VerifiedBootState,
    pub verified_boot_hash: [u8; 32],
    pub os_version: u32,    // e.g. 160000 for Android 16
    pub os_patchlevel: u32, // e.g. 202609
}

impl RootOfTrust {
    pub fn locked_green(os_version: u32, os_patchlevel: u32, boot_hash: [u8; 32]) -> Self {
        Self {
            verified_boot_key: boot_hash,
            device_locked: true,
            verified_boot_state: VerifiedBootState::Verified,
            verified_boot_hash: boot_hash,
            os_version,
            os_patchlevel,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AttestationRequest {
    pub algorithm: KeyboxAlgorithm,
    pub challenge: Vec<u8>,
    pub app_id: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationResponse {
    pub mode: StrongBoxMode,
    pub root_of_trust: RootOfTrust,
    pub certificate_chain_pem: Vec<String>,
}

pub trait StrongBoxProvider: Send {
    fn mode(&self) -> StrongBoxMode;
    fn root_of_trust(&self) -> &RootOfTrust;
    fn attest(&self, req: &AttestationRequest) -> Result<AttestationResponse, String>;
}

/// Mode A: Software StrongBox backed by a locally loaded keybox XML.
pub struct EmuKeyboxStrongBox {
    rot: RootOfTrust,
    keybox: ParsedKeybox,
}

impl EmuKeyboxStrongBox {
    pub fn new(rot: RootOfTrust, keybox: ParsedKeybox) -> Self {
        Self { rot, keybox }
    }
}

impl StrongBoxProvider for EmuKeyboxStrongBox {
    fn mode(&self) -> StrongBoxMode {
        StrongBoxMode::EmuKeybox
    }

    fn root_of_trust(&self) -> &RootOfTrust {
        &self.rot
    }

    fn attest(&self, req: &AttestationRequest) -> Result<AttestationResponse, String> {
        if req.challenge.is_empty() {
            return Err("attestation challenge must not be empty".to_string());
        }
        let entry = self
            .keybox
            .entry_for(req.algorithm)
            .ok_or_else(|| format!("keybox has no entry for {:?}", req.algorithm))?;
        Ok(AttestationResponse {
            mode: StrongBoxMode::EmuKeybox,
            root_of_trust: self.rot.clone(),
            certificate_chain_pem: entry.certificate_chain_pem.clone(),
        })
    }
}

/// Mode B: Locked-bootloader host StrongBox bridge (same-OEM/same-build hosts).
pub struct HostBridgeStrongBox {
    rot: RootOfTrust,
    socket_path: String,
}

impl HostBridgeStrongBox {
    pub fn new(rot: RootOfTrust, socket_path: impl Into<String>) -> Self {
        Self {
            rot,
            socket_path: socket_path.into(),
        }
    }

    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }
}

impl StrongBoxProvider for HostBridgeStrongBox {
    fn mode(&self) -> StrongBoxMode {
        StrongBoxMode::HostBridge
    }

    fn root_of_trust(&self) -> &RootOfTrust {
        &self.rot
    }

    fn attest(&self, _req: &AttestationRequest) -> Result<AttestationResponse, String> {
        Err(format!(
            "host StrongBox IPC bridge at '{}' is not connected yet (Phase 3 on-device daemon)",
            self.socket_path
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emu_strongbox_returns_verified_locked_attestation() {
        let xml = r#"
        <AndroidAttestation><Keybox DeviceID="D1">
          <Key algorithm="ecdsa">
            <PrivateKey format="pem">KEY</PrivateKey>
            <CertificateChain>
              <Certificate format="pem">LEAF</Certificate>
              <Certificate format="pem">ROOT</Certificate>
            </CertificateChain>
          </Key>
        </Keybox></AndroidAttestation>
        "#;
        let kb = ParsedKeybox::parse_xml(xml).unwrap();
        let rot = RootOfTrust::locked_green(160000, 202609, [0xAB; 32]);
        let sb = EmuKeyboxStrongBox::new(rot, kb);

        let resp = sb
            .attest(&AttestationRequest {
                algorithm: KeyboxAlgorithm::Ecdsa,
                challenge: b"nonce-123".to_vec(),
                app_id: b"com.example.app".to_vec(),
            })
            .unwrap();
        assert_eq!(resp.mode, StrongBoxMode::EmuKeybox);
        assert!(resp.root_of_trust.device_locked);
        assert_eq!(resp.root_of_trust.verified_boot_state, VerifiedBootState::Verified);
        assert_eq!(resp.certificate_chain_pem, vec!["LEAF", "ROOT"]);
    }
}
