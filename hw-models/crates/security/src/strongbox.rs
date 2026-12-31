// SPDX-License-Identifier: GPL-3.0-only

//! Pluggable StrongBox / KeyMint provider abstraction for `SilicaVM`.
//!
//! Supports two runtime attestation modes:
//!   - `EmuKeyboxStrongBox`: Software-emulated StrongBox backed by a local
//!     user-provided keybox (required for cross-OEM guests such as Sony Xperia
//!     on a Samsung host, or multi-instance synthetic identities).
//!   - `HostBridgeStrongBox`: Proxies KeyMint attestation over a local Unix
//!     domain socket (`SILICAVM_STRONGBOX_SOCK`) to a locked-bootloader host
//!     StrongBox daemon when host and guest share model/build.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use core_bus::StrongBoxMode;

use crate::keybox::{KeyboxAlgorithm, ParsedKeybox};

/// Binary IPC magic for the `HostBridgeStrongBox` Unix-socket protocol.
pub const HOST_STRONGBOX_MAGIC: [u8; 4] = *b"SVSB";
pub const HOST_STRONGBOX_VERSION: u32 = 1;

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
    pub os_version: u32,    // e.g. 170000 for Android 17
    pub os_patchlevel: u32, // e.g. 202611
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
///
/// Speaks a compact framed binary protocol over a local Unix stream socket:
///   Request:
///     `magic[4] = "SVSB"` | `version: u32 LE (1)` | `algo: u32 LE (0=ECDSA, 1=RSA)`
///     `challenge_len: u32 LE` | `app_id_len: u32 LE` | `challenge` | `app_id`
///   Response:
///     `magic[4] = "SVSB"` | `status: u32 LE (0=OK)` | `cert_count: u32 LE`
///     repeated `cert_count` times: `cert_len: u32 LE` | `cert_utf8_pem_or_der_bytes`
pub struct HostBridgeStrongBox {
    rot: RootOfTrust,
    socket_path: String,
    timeout: Duration,
}

impl HostBridgeStrongBox {
    pub fn new(rot: RootOfTrust, socket_path: impl Into<String>) -> Self {
        Self {
            rot,
            socket_path: socket_path.into(),
            timeout: Duration::from_millis(1500),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    /// Perform a raw DER certificate-chain request over the host StrongBox socket.
    pub fn attest_der_chain(&self, req: &AttestationRequest) -> Result<Vec<Vec<u8>>, String> {
        if req.challenge.is_empty() {
            return Err("attestation challenge must not be empty".to_string());
        }
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            format!(
                "failed to connect to host StrongBox bridge '{}': {e}",
                self.socket_path
            )
        })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let algo_u32: u32 = match req.algorithm {
            KeyboxAlgorithm::Ecdsa => 0,
            KeyboxAlgorithm::Rsa => 1,
        };
        let mut frame = Vec::with_capacity(20 + req.challenge.len() + req.app_id.len());
        frame.extend_from_slice(&HOST_STRONGBOX_MAGIC);
        frame.extend_from_slice(&HOST_STRONGBOX_VERSION.to_le_bytes());
        frame.extend_from_slice(&algo_u32.to_le_bytes());
        frame.extend_from_slice(&(req.challenge.len() as u32).to_le_bytes());
        frame.extend_from_slice(&(req.app_id.len() as u32).to_le_bytes());
        frame.extend_from_slice(&req.challenge);
        frame.extend_from_slice(&req.app_id);

        stream
            .write_all(&frame)
            .map_err(|e| format!("host StrongBox write failed: {e}"))?;
        let _ = stream.flush();

        let mut hdr = [0u8; 12];
        stream
            .read_exact(&mut hdr)
            .map_err(|e| format!("host StrongBox response header read failed: {e}"))?;
        if hdr[0..4] != HOST_STRONGBOX_MAGIC {
            return Err("host StrongBox returned invalid protocol magic".to_string());
        }
        let status = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if status != 0 {
            return Err(format!("host StrongBox rejected attestation (status={status})"));
        }
        let count = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
        if count == 0 || count > 16 {
            return Err(format!("host StrongBox returned invalid cert count {count}"));
        }
        let mut certs = Vec::with_capacity(count);
        for _ in 0..count {
            let mut len_buf = [0u8; 4];
            stream
                .read_exact(&mut len_buf)
                .map_err(|e| format!("host StrongBox cert length read failed: {e}"))?;
            let clen = u32::from_le_bytes(len_buf) as usize;
            if clen == 0 || clen > 32 * 1024 {
                return Err(format!("host StrongBox returned invalid cert size {clen}"));
            }
            let mut cert = vec![0u8; clen];
            stream
                .read_exact(&mut cert)
                .map_err(|e| format!("host StrongBox cert body read failed: {e}"))?;
            certs.push(cert);
        }
        Ok(certs)
    }

    /// Encode a host StrongBox daemon response frame (helper for on-device daemon & tests).
    pub fn encode_response_frame(status: u32, certs: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&HOST_STRONGBOX_MAGIC);
        out.extend_from_slice(&status.to_le_bytes());
        out.extend_from_slice(&(certs.len() as u32).to_le_bytes());
        for cert in certs {
            out.extend_from_slice(&(cert.len() as u32).to_le_bytes());
            out.extend_from_slice(cert);
        }
        out
    }
}

impl StrongBoxProvider for HostBridgeStrongBox {
    fn mode(&self) -> StrongBoxMode {
        StrongBoxMode::HostBridge
    }

    fn root_of_trust(&self) -> &RootOfTrust {
        &self.rot
    }

    fn attest(&self, req: &AttestationRequest) -> Result<AttestationResponse, String> {
        let raw_certs = self.attest_der_chain(req)?;
        let certs_pem: Vec<String> = raw_certs
            .into_iter()
            .map(|c| String::from_utf8_lossy(&c).into_owned())
            .collect();
        Ok(AttestationResponse {
            mode: StrongBoxMode::HostBridge,
            root_of_trust: self.rot.clone(),
            certificate_chain_pem: certs_pem,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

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
        let rot = RootOfTrust::locked_green(170000, 202611, [0xAB; 32]);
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
        assert_eq!(
            resp.root_of_trust.verified_boot_state,
            VerifiedBootState::Verified
        );
        assert_eq!(resp.certificate_chain_pem, vec!["LEAF", "ROOT"]);
    }

    #[test]
    fn host_bridge_strongbox_ipc_roundtrip() {
        let sock_path = format!(
            "/tmp/silicavm-sb-test-{}.sock",
            std::process::id()
        );
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut hdr = [0u8; 20];
            conn.read_exact(&mut hdr).unwrap();
            assert_eq!(&hdr[0..4], &HOST_STRONGBOX_MAGIC);
            let ch_len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
            let app_len = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
            let mut body = vec![0u8; ch_len + app_len];
            conn.read_exact(&mut body).unwrap();
            assert_eq!(&body[..ch_len], b"chal-999");
            assert_eq!(&body[ch_len..], b"com.google.android.gms");

            let rsp = HostBridgeStrongBox::encode_response_frame(
                0,
                &[b"HOST_LEAF_CERT", b"HOST_ROOT_CERT"],
            );
            conn.write_all(&rsp).unwrap();
        });

        let rot = RootOfTrust::locked_green(170000, 202611, [0xCD; 32]);
        let bridge = HostBridgeStrongBox::new(rot, &sock_path);
        let resp = bridge
            .attest(&AttestationRequest {
                algorithm: KeyboxAlgorithm::Ecdsa,
                challenge: b"chal-999".to_vec(),
                app_id: b"com.google.android.gms".to_vec(),
            })
            .unwrap();
        assert_eq!(resp.mode, StrongBoxMode::HostBridge);
        assert_eq!(
            resp.certificate_chain_pem,
            vec!["HOST_LEAF_CERT", "HOST_ROOT_CERT"]
        );

        server.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }
}
