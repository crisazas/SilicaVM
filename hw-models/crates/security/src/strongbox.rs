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
pub const HOST_STRONGBOX_VERSION_V2: u32 = 2;

/// SVSB v2 operation codes.
pub const SVSB_OP_GENERATE_ATTESTED_KEY: u32 = 1;
pub const SVSB_OP_SIGN: u32 = 2;
pub const SVSB_OP_DELETE_KEY: u32 = 3;
pub const SVSB_OP_PROBE: u32 = 4;

pub const SVSB_FLAG_NO_AUTH_REQUIRED: u32 = 1 << 0;
pub const SVSB_FLAG_HAS_CREATION_DATETIME: u32 = 1 << 1;

/// SVSB v2 request to generate a hardware-backed attested key on the host KeyMint/StrongBox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyGenRequest {
    pub algorithm: u32,
    pub key_size: u32,
    pub ec_curve: Option<u32>,
    pub purposes: Vec<u32>,
    pub digests: Vec<u32>,
    pub paddings: Vec<u32>,
    pub challenge: Vec<u8>,
    pub app_id: Vec<u8>,
    pub no_auth_required: bool,
    pub creation_datetime_ms: Option<u64>,
}

/// SVSB v2 response containing the opaque host hardware key blob and DER certificate chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyGenResponse {
    pub security_level: u32,
    pub key_blob: Vec<u8>,
    pub cert_chain_der: Vec<Vec<u8>>,
}

/// SVSB v2 request to sign data with a previously generated opaque host hardware key blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSignRequest {
    pub algorithm: u32,
    pub digest: u32,
    pub padding: u32,
    pub key_blob: Vec<u8>,
    pub data: Vec<u8>,
}

/// SVSB v2 host KeyMint/StrongBox capability report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostProbeInfo {
    pub security_level: u32,
    pub version_number: u32,
    pub name: String,
    pub author: String,
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32_vec(out: &mut Vec<u8>, vals: &[u32]) {
    push_u32(out, vals.len() as u32);
    for v in vals {
        push_u32(out, *v);
    }
}

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    push_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let s = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated u32 in SVSB v2 payload".to_string())?;
        self.pos += 4;
        Ok(u32::from_le_bytes(s.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let s = self
            .buf
            .get(self.pos..self.pos + 8)
            .ok_or_else(|| "truncated u64 in SVSB v2 payload".to_string())?;
        self.pos += 8;
        Ok(u64::from_le_bytes(s.try_into().unwrap()))
    }

    fn read_u32_vec(&mut self, max_items: usize) -> Result<Vec<u32>, String> {
        let n = self.read_u32()? as usize;
        if n > max_items {
            return Err(format!("SVSB v2 u32 list too large ({n})"));
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.read_u32()?);
        }
        Ok(out)
    }

    fn read_bytes(&mut self, max_len: usize) -> Result<Vec<u8>, String> {
        let n = self.read_u32()? as usize;
        if n > max_len {
            return Err(format!("SVSB v2 byte slice too large ({n})"));
        }
        let s = self
            .buf
            .get(self.pos..self.pos + n)
            .ok_or_else(|| "truncated bytes in SVSB v2 payload".to_string())?;
        self.pos += n;
        Ok(s.to_vec())
    }
}

impl HostKeyGenRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.challenge.len() + self.app_id.len());
        push_u32(&mut out, self.algorithm);
        push_u32(&mut out, self.key_size);
        push_u32(&mut out, self.ec_curve.unwrap_or(u32::MAX));
        push_u32_vec(&mut out, &self.purposes);
        push_u32_vec(&mut out, &self.digests);
        push_u32_vec(&mut out, &self.paddings);
        push_bytes(&mut out, &self.challenge);
        push_bytes(&mut out, &self.app_id);
        let mut flags = 0u32;
        if self.no_auth_required {
            flags |= SVSB_FLAG_NO_AUTH_REQUIRED;
        }
        if self.creation_datetime_ms.is_some() {
            flags |= SVSB_FLAG_HAS_CREATION_DATETIME;
        }
        push_u32(&mut out, flags);
        push_u64(&mut out, self.creation_datetime_ms.unwrap_or(0));
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let mut r = WireReader::new(payload);
        let algorithm = r.read_u32()?;
        let key_size = r.read_u32()?;
        let raw_curve = r.read_u32()?;
        let ec_curve = if raw_curve == u32::MAX {
            None
        } else {
            Some(raw_curve)
        };
        let purposes = r.read_u32_vec(32)?;
        let digests = r.read_u32_vec(32)?;
        let paddings = r.read_u32_vec(32)?;
        let challenge = r.read_bytes(16 * 1024)?;
        let app_id = r.read_bytes(64 * 1024)?;
        let flags = r.read_u32()?;
        let dt_raw = r.read_u64()?;
        Ok(Self {
            algorithm,
            key_size,
            ec_curve,
            purposes,
            digests,
            paddings,
            challenge,
            app_id,
            no_auth_required: (flags & SVSB_FLAG_NO_AUTH_REQUIRED) != 0,
            creation_datetime_ms: if (flags & SVSB_FLAG_HAS_CREATION_DATETIME) != 0 {
                Some(dt_raw)
            } else {
                None
            },
        })
    }
}

impl HostKeyGenResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.key_blob.len() + self.cert_chain_der.len() * 1024);
        push_u32(&mut out, self.security_level);
        push_bytes(&mut out, &self.key_blob);
        push_u32(&mut out, self.cert_chain_der.len() as u32);
        for cert in &self.cert_chain_der {
            push_bytes(&mut out, cert);
        }
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let mut r = WireReader::new(payload);
        let security_level = r.read_u32()?;
        let key_blob = r.read_bytes(64 * 1024)?;
        let cert_count = r.read_u32()? as usize;
        if cert_count == 0 || cert_count > 16 {
            return Err(format!("SVSB v2 invalid cert count {cert_count}"));
        }
        let mut cert_chain_der = Vec::with_capacity(cert_count);
        for _ in 0..cert_count {
            let cert = r.read_bytes(32 * 1024)?;
            if cert.is_empty() {
                return Err("SVSB v2 empty certificate entry".to_string());
            }
            cert_chain_der.push(cert);
        }
        Ok(Self {
            security_level,
            key_blob,
            cert_chain_der,
        })
    }
}

impl HostSignRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.key_blob.len() + self.data.len());
        push_u32(&mut out, self.algorithm);
        push_u32(&mut out, self.digest);
        push_u32(&mut out, self.padding);
        push_bytes(&mut out, &self.key_blob);
        push_bytes(&mut out, &self.data);
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let mut r = WireReader::new(payload);
        let algorithm = r.read_u32()?;
        let digest = r.read_u32()?;
        let padding = r.read_u32()?;
        let key_blob = r.read_bytes(64 * 1024)?;
        let data = r.read_bytes(1024 * 1024)?;
        Ok(Self {
            algorithm,
            digest,
            padding,
            key_blob,
            data,
        })
    }
}

impl HostProbeInfo {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.name.len() + self.author.len());
        push_u32(&mut out, self.security_level);
        push_u32(&mut out, self.version_number);
        push_bytes(&mut out, self.name.as_bytes());
        push_bytes(&mut out, self.author.as_bytes());
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let mut r = WireReader::new(payload);
        let security_level = r.read_u32()?;
        let version_number = r.read_u32()?;
        let name = String::from_utf8_lossy(&r.read_bytes(1024)?).into_owned();
        let author = String::from_utf8_lossy(&r.read_bytes(1024)?).into_owned();
        Ok(Self {
            security_level,
            version_number,
            name,
            author,
        })
    }
}

/// Encode a framed SVSB v2 response (`magic | version=2 | status: i32 | payload_len | payload`).
pub fn encode_svsb_v2_response(status: i32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(&HOST_STRONGBOX_MAGIC);
    out.extend_from_slice(&HOST_STRONGBOX_VERSION_V2.to_le_bytes());
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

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
            timeout: Duration::from_millis(5000),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    fn transact_v2(&self, opcode: u32, payload: &[u8]) -> Result<Vec<u8>, String> {
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            format!(
                "failed to connect to host StrongBox bridge '{}': {e}",
                self.socket_path
            )
        })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let mut frame = Vec::with_capacity(16 + payload.len());
        frame.extend_from_slice(&HOST_STRONGBOX_MAGIC);
        frame.extend_from_slice(&HOST_STRONGBOX_VERSION_V2.to_le_bytes());
        frame.extend_from_slice(&opcode.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(payload);

        stream
            .write_all(&frame)
            .map_err(|e| format!("host StrongBox v2 write failed: {e}"))?;
        let _ = stream.flush();

        let mut hdr = [0u8; 16];
        stream
            .read_exact(&mut hdr)
            .map_err(|e| format!("host StrongBox v2 header read failed: {e}"))?;
        if hdr[0..4] != HOST_STRONGBOX_MAGIC {
            return Err("host StrongBox v2 returned invalid protocol magic".to_string());
        }
        let ver = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if ver != HOST_STRONGBOX_VERSION_V2 {
            return Err(format!("host StrongBox v2 unexpected version {ver}"));
        }
        let status = i32::from_le_bytes(hdr[8..12].try_into().unwrap());
        let resp_len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
        if resp_len > 2 * 1024 * 1024 {
            return Err(format!("host StrongBox v2 response too large ({resp_len})"));
        }
        let mut resp = vec![0u8; resp_len];
        if resp_len > 0 {
            stream
                .read_exact(&mut resp)
                .map_err(|e| format!("host StrongBox v2 payload read failed: {e}"))?;
        }
        if status != 0 {
            let msg = if resp.is_empty() {
                format!("host StrongBox v2 op={opcode} failed (status={status})")
            } else {
                format!(
                    "host StrongBox v2 op={opcode} failed (status={status}): {}",
                    String::from_utf8_lossy(&resp)
                )
            };
            return Err(msg);
        }
        Ok(resp)
    }

    /// Generate a hardware-attested key on the physical host KeyMint/StrongBox.
    /// Returns an opaque host key blob (private key never leaves host TEE/SPU)
    /// paired with its real Google-rooted DER certificate chain.
    pub fn generate_attested_key(
        &self,
        req: &HostKeyGenRequest,
    ) -> Result<HostKeyGenResponse, String> {
        if req.challenge.is_empty() {
            return Err("attestation challenge must not be empty".to_string());
        }
        let resp = self.transact_v2(SVSB_OP_GENERATE_ATTESTED_KEY, &req.encode())?;
        HostKeyGenResponse::decode(&resp)
    }

    /// Sign `req.data` using an opaque host hardware key blob returned by `generate_attested_key`.
    pub fn sign_with_host_key(&self, req: &HostSignRequest) -> Result<Vec<u8>, String> {
        let resp = self.transact_v2(SVSB_OP_SIGN, &req.encode())?;
        let mut r = WireReader::new(&resp);
        r.read_bytes(16 * 1024)
    }

    /// Delete an opaque host hardware key blob when the guest removes the key.
    pub fn delete_host_key(&self, key_blob: &[u8]) -> Result<(), String> {
        let mut payload = Vec::with_capacity(4 + key_blob.len());
        push_bytes(&mut payload, key_blob);
        let _ = self.transact_v2(SVSB_OP_DELETE_KEY, &payload)?;
        Ok(())
    }

    /// Query the physical host KeyMint/StrongBox hardware metadata.
    pub fn probe(&self) -> Result<HostProbeInfo, String> {
        let resp = self.transact_v2(SVSB_OP_PROBE, &[])?;
        HostProbeInfo::decode(&resp)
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

    #[test]
    fn host_bridge_svsb_v2_keygen_sign_delete_probe_roundtrip() {
        let sock_path = format!(
            "/tmp/silicavm-sb-v2-test-{}.sock",
            std::process::id()
        );
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut conn, _) = listener.accept().unwrap();
                let mut hdr = [0u8; 16];
                conn.read_exact(&mut hdr).unwrap();
                assert_eq!(&hdr[0..4], &HOST_STRONGBOX_MAGIC);
                assert_eq!(
                    u32::from_le_bytes(hdr[4..8].try_into().unwrap()),
                    HOST_STRONGBOX_VERSION_V2
                );
                let op = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
                let plen = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
                let mut payload = vec![0u8; plen];
                if plen > 0 {
                    conn.read_exact(&mut payload).unwrap();
                }
                let rsp = match op {
                    SVSB_OP_PROBE => {
                        let info = HostProbeInfo {
                            security_level: 2,
                            version_number: 300,
                            name: "StrongBox KeyMint".into(),
                            author: "Qualcomm".into(),
                        };
                        encode_svsb_v2_response(0, &info.encode())
                    }
                    SVSB_OP_GENERATE_ATTESTED_KEY => {
                        let req = HostKeyGenRequest::decode(&payload).unwrap();
                        assert_eq!(req.algorithm, 3);
                        assert_eq!(req.challenge, b"play-integrity-nonce");
                        let resp = HostKeyGenResponse {
                            security_level: 2,
                            key_blob: b"S:opaque-host-spu-blob".to_vec(),
                            cert_chain_der: vec![b"DER_LEAF".to_vec(), b"DER_GOOGLE_ROOT".to_vec()],
                        };
                        encode_svsb_v2_response(0, &resp.encode())
                    }
                    SVSB_OP_SIGN => {
                        let req = HostSignRequest::decode(&payload).unwrap();
                        assert_eq!(req.key_blob, b"S:opaque-host-spu-blob");
                        assert_eq!(req.data, b"tbs-payload");
                        let mut body = Vec::new();
                        push_bytes(&mut body, b"REAL_HW_SIG");
                        encode_svsb_v2_response(0, &body)
                    }
                    SVSB_OP_DELETE_KEY => {
                        let mut r = WireReader::new(&payload);
                        assert_eq!(r.read_bytes(1024).unwrap(), b"S:opaque-host-spu-blob");
                        encode_svsb_v2_response(0, &[])
                    }
                    other => panic!("unexpected op {other}"),
                };
                conn.write_all(&rsp).unwrap();
            }
        });

        let rot = RootOfTrust::locked_green(170000, 202611, [0xEF; 32]);
        let bridge = HostBridgeStrongBox::new(rot, &sock_path);

        let info = bridge.probe().unwrap();
        assert_eq!(info.security_level, 2);
        assert_eq!(info.name, "StrongBox KeyMint");

        let kg = bridge
            .generate_attested_key(&HostKeyGenRequest {
                algorithm: 3,
                key_size: 256,
                ec_curve: Some(1),
                purposes: vec![2],
                digests: vec![4],
                paddings: vec![],
                challenge: b"play-integrity-nonce".to_vec(),
                app_id: b"com.google.android.gms".to_vec(),
                no_auth_required: true,
                creation_datetime_ms: Some(1_798_830_231_000),
            })
            .unwrap();
        assert_eq!(kg.key_blob, b"S:opaque-host-spu-blob");
        assert_eq!(kg.cert_chain_der.len(), 2);

        let sig = bridge
            .sign_with_host_key(&HostSignRequest {
                algorithm: 3,
                digest: 4,
                padding: 0,
                key_blob: kg.key_blob.clone(),
                data: b"tbs-payload".to_vec(),
            })
            .unwrap();
        assert_eq!(sig, b"REAL_HW_SIG");

        bridge.delete_host_key(&kg.key_blob).unwrap();

        server.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }
}
