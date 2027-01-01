// SPDX-License-Identifier: GPL-3.0-only

//! Clean-room Qualcomm KeyMint v3 Trusted Application (`keymaster64`) engine
//! over MINK / `smcinvoke`.
//!
//! Speaks the exact CBOR wire protocol expected by stock SM8750 `libqtikeymint.so`
//! and `libkeymasterdeviceutils.so` (`KeymasterUtils::sendCmd`):
//!   - Request (`bi[0]`):  `[cmd_id: u32 LE][cbor_payload...]`
//!   - Response (`bo[0]`): `[status: i32 LE (0 = KM_ERROR_OK)][cbor_len: u32 LE][cbor_payload...]`
//!
//! Cryptographic capabilities:
//!   - AES-256-GCM (NIST FIPS 197 + SP 800-38D) & HMAC-SHA256 (`vold` FBE + `keystore2`)
//!   - NIST P-256 (`secp256r1`) ECDSA keygen, RFC 6979 sign, and verify
//!   - RSA-2048 keygen, PKCS#1 v1.5 and RSA-PSS sign, and verify
//!   - X.509 v3 DER certificate chain generation with Android Key Attestation
//!     extension (OID `1.3.6.1.4.1.11129.2.1.17`) embedding `RootOfTrust`
//!     (`deviceLocked = true`, `verifiedBootState = Verified`, `verifiedBootHash`)
//!   - Runtime `keybox.xml` loader (`SILICAVM_KEYBOX_PATH`), `HostBridgeStrongBox`
//!     IPC delegation (`SILICAVM_STRONGBOX_SOCK`), deterministic fallback CA, and
//!     persistent container-seeded `master_key` wrapping across reboots
//!   - `CMD_KEYMINT_GET_ROT` (`0x311f`) returning a `COSE_Mac0`-authenticated
//!     KeyMint v3 `RootOfTrust` structure.

use std::collections::BTreeMap;

use security::keybox::{KeyboxAlgorithm, ParsedKeybox};
use security::strongbox::{
    AttestationRequest, HostBridgeStrongBox, HostKeyGenRequest, HostSignRequest, RootOfTrust,
};

use crate::keymint_crypto::{
    build_fallback_ec_ca, build_fallback_rsa_ca, build_key_attestation_description_der,
    build_x509_v3_cert, der_cn_dn, extract_x509_spki_der, extract_x509_subject_der, hkdf_sha256_32,
    hmac_sha256, p256_ecdsa_sign_digest, p256_ecdsa_verify_digest, p256_public_from_private,
    p256_scalar_from_seed, parse_der_private_key, parse_pem_private_key, pem_to_der, sha384,
    sha512, AttestationExtensionParams, PublicKey, RsaKeyPair, SigningKey,
};
pub(crate) use crate::keymint_crypto::sha256;

// Keymaster/KeyMint command IDs verified against SM8750 `libqtikeymint.so`
const CMD_LEGACY_GET_VERSION: u32 = 0x0200;
const CMD_LEGACY_SET_VERSION: u32 = 0x0207;
const CMD_LEGACY_GET_HMAC_PARAMS: u32 = 0x020e;
const CMD_LEGACY_COMPUTE_HMAC: u32 = 0x020f;
const CMD_LEGACY_GET_DATE_SUPPORT: u32 = 0x0215;
const CMD_LEGACY_CONFIGURE: u32 = 0x0116;

const CMD_KM_GENERATE_KEY: u32 = 0x2108;
const CMD_KM_GET_KEY_CHARACTERISTICS: u32 = 0x2109;
const CMD_KM_IMPORT_KEY: u32 = 0x210b;
const CMD_KM_EXPORT_KEY: u32 = 0x210c;
const CMD_KM_DELETE_KEY: u32 = 0x210d;
const CMD_KM_BEGIN: u32 = 0x210f;
const CMD_KM_UPDATE: u32 = 0x2111;
const CMD_KM_FINISH: u32 = 0x2112;
const CMD_KM_ABORT_OPERATION: u32 = 0x2113;
const CMD_KM_UPGRADE_KEY: u32 = 0x2114;
const CMD_KM_CONFIGURE: u32 = 0x2116;
const CMD_KM_ATTEST_KEY: u32 = 0x2118;
const CMD_KM_EARLY_BOOT_ENDED_A: u32 = 0x2119;
const CMD_KM_EARLY_BOOT_ENDED_B: u32 = 0x211c;
const CMD_KM_DEVICE_LOCKED_A: u32 = 0x211a;
const CMD_KM_DEVICE_LOCKED_B: u32 = 0x211d;
const CMD_KM_GET_HMAC_SHARING_PARAMS: u32 = 0x220e;
const CMD_KM_COMPUTE_SHARED_HMAC: u32 = 0x220f;
const CMD_KM_COMPUTE_SHARED_HMAC_V2: u32 = 0x2707;

const CMD_KEYMINT_GENERATE_KEY: u32 = 0x3108;
const CMD_KEYMINT_IMPORT_KEY: u32 = 0x310b;
const CMD_KEYMINT_BEGIN: u32 = 0x310f;
const CMD_KEYMINT_UPDATE: u32 = 0x3111;
const CMD_KEYMINT_FINISH: u32 = 0x3112;
const CMD_KEYMINT_UPDATE_AAD: u32 = 0x311b;
const CMD_KEYMINT_GENERATE_TIMESTAMP: u32 = 0x311c;
const CMD_KEYMINT_CONVERT_STORAGE_KEY: u32 = 0x311d;
const CMD_KEYMINT_GET_ROT: u32 = 0x311f;
const CMD_KEYMINT_SET_VERSION: u32 = 0x3121;
const CMD_KEYMINT_GET_HEAP_INFO: u32 = 0x3123;

// Qualcomm KeyMint CBOR map integer keys (verified against `libqtikeymint.so` `KeymasterSerialize`)
const CBOR_KEY_PARAMS: u64 = 0x16;
const CBOR_KEY_KEY_BLOB: u64 = 0x17;
const CBOR_KEY_CERT_COUNT: u64 = 0x20;
const CBOR_KEY_CERT_ENTRY: u64 = 0x21;
const CBOR_KEY_OP_HANDLE: u64 = 0x22;
const CBOR_KEY_INPUT_DATA: u64 = 0x23;
const CBOR_KEY_OUTPUT_DATA: u64 = 0x24;
const CBOR_KEY_INPUT_CONSUMED: u64 = 0x25;
const CBOR_KEY_SIGNATURE: u64 = 0x26;
const CBOR_KEY_HMAC_SEED: u64 = 0x29;
const CBOR_KEY_HMAC_NONCE: u64 = 0x2a;
const CBOR_KEY_HMAC_CHECK: u64 = 0x2c;
const CBOR_KEY_TS_CHALLENGE: u64 = 0x2f;
const CBOR_KEY_TS_MILLIS: u64 = 0x30;
const CBOR_KEY_TS_MAC: u64 = 0x32;
const CBOR_KEY_ATTEST_KEY_MAP: u64 = 0x33;
const CBOR_KEY_NOT_BEFORE_TM: u64 = 0x34;
const CBOR_KEY_NOT_AFTER_TM: u64 = 0x35;
const CBOR_KEY_ISSUER_SUBJECT: u64 = 0x36;

const KEY_BLOB_MAGIC_KMKD: u64 = 0x4b4d_4b44; // "KMKD"
const KEY_BLOB_FLAGS_RAW: u64 = 1;
const KEY_BLOB_FLAGS_GCM_WRAPPED: u64 = 2;
/// Inner GCM-plaintext marker for host-bridged hardware keys so the outer KMKD
/// CBOR envelope stays 100% identical to stock `KEY_BLOB_FLAGS_GCM_WRAPPED` (`flags=2`).
const HOST_BRIDGED_INNER_MAGIC: &[u8; 8] = b"SVHB_V2\0";

// Android Keymaster / KeyMint tag constants
const KM_TAG_PURPOSE: u32 = 0x2000_0001;
const KM_TAG_ALGORITHM: u32 = 0x1000_0002;
const KM_TAG_KEY_SIZE: u32 = 0x3000_0003;
const KM_TAG_DIGEST: u32 = 0x2000_0005;
const KM_TAG_PADDING: u32 = 0x2000_0006;
const KM_TAG_MIN_MAC_LENGTH: u32 = 0x3000_0008;
const KM_TAG_EC_CURVE: u32 = 0x1000_000a;
const KM_TAG_RSA_PUBLIC_EXPONENT: u32 = 0x5000_00c8;
const KM_TAG_NO_AUTH_REQUIRED: u32 = 0x7000_01f7;
const KM_TAG_CREATION_DATETIME: u32 = 0x6000_02bd;
const KM_TAG_ORIGIN: u32 = 0x1000_02be;
const KM_TAG_OS_VERSION: u32 = 0x3000_02c1;
const KM_TAG_OS_PATCHLEVEL: u32 = 0x3000_02c2;
const KM_TAG_ATTESTATION_CHALLENGE: u32 = 0x9000_02c4;
const KM_TAG_ATTESTATION_APPLICATION_ID: u32 = 0x9000_02c5;
const KM_TAG_ATTESTATION_ID_BRAND: u32 = 0x9000_02c6;
const KM_TAG_ATTESTATION_ID_DEVICE: u32 = 0x9000_02c7;
const KM_TAG_ATTESTATION_ID_PRODUCT: u32 = 0x9000_02c8;
const KM_TAG_ATTESTATION_ID_SERIAL: u32 = 0x9000_02c9;
const KM_TAG_ATTESTATION_ID_IMEI: u32 = 0x9000_02ca;
const KM_TAG_ATTESTATION_ID_MANUFACTURER: u32 = 0x9000_02cc;
const KM_TAG_ATTESTATION_ID_MODEL: u32 = 0x9000_02cd;
const KM_TAG_VENDOR_PATCHLEVEL: u32 = 0x3000_02ce;
const KM_TAG_BOOT_PATCHLEVEL: u32 = 0x3000_02cf;
const KM_TAG_ASSOCIATED_DATA: u32 = 0x9000_03e8;
const KM_TAG_NONCE: u32 = 0x9000_03e9;
const KM_TAG_MAC_LENGTH: u32 = 0x3000_03eb;
const KM_TAG_CERTIFICATE_SERIAL: u32 = 0x8000_03ee;
const KM_TAG_CERTIFICATE_SUBJECT: u32 = 0x9000_03ef;

const KM_PURPOSE_ENCRYPT: u32 = 0;
const KM_PURPOSE_DECRYPT: u32 = 1;
const KM_PURPOSE_SIGN: u32 = 2;
const KM_PURPOSE_VERIFY: u32 = 3;
const KM_PURPOSE_ATTEST_KEY: u32 = 7;

const KM_ALGORITHM_RSA: u32 = 1;
const KM_ALGORITHM_EC: u32 = 3;
const KM_ALGORITHM_AES: u32 = 32;
const KM_ALGORITHM_HMAC: u32 = 128;

const KM_DIGEST_NONE: u32 = 0;
const KM_DIGEST_SHA_2_256: u32 = 4;
const KM_DIGEST_SHA_2_384: u32 = 5;
const KM_DIGEST_SHA_2_512: u32 = 6;

const KM_PAD_RSA_PSS: u32 = 3;
const KM_PAD_RSA_PKCS1_1_5_SIGN: u32 = 5;

const KM_EC_CURVE_P_256: u32 = 1;

// ---------------------------------------------------------------------------
// Minimal Zero-Dependency CBOR Codec (preserves duplicate integer map keys!)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CborVal {
    Uint(u64),
    Nint(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborVal>),
    Map(Vec<(u64, CborVal)>),
    Bool(bool),
    Null,
}

fn cbor_encode_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let m = major << 5;
    if val < 24 {
        out.push(m | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(m | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(m | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(m | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn cbor_encode(val: &CborVal, out: &mut Vec<u8>) {
    match val {
        CborVal::Uint(v) => cbor_encode_head(out, 0, *v),
        CborVal::Nint(v) => {
            let enc = (-1i64 - *v) as u64;
            cbor_encode_head(out, 1, enc);
        }
        CborVal::Bytes(b) => {
            cbor_encode_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        CborVal::Text(s) => {
            cbor_encode_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        CborVal::Array(items) => {
            cbor_encode_head(out, 4, items.len() as u64);
            for item in items {
                cbor_encode(item, out);
            }
        }
        CborVal::Map(entries) => {
            cbor_encode_head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                cbor_encode_head(out, 0, *k);
                cbor_encode(v, out);
            }
        }
        CborVal::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        CborVal::Null => out.push(0xf6),
    }
}

fn cbor_to_bytes(val: &CborVal) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_encode(val, &mut out);
    out
}

fn cbor_read_head(buf: &[u8], pos: &mut usize) -> Option<(u8, u64)> {
    let b = *buf.get(*pos)?;
    *pos += 1;
    let major = b >> 5;
    let ai = b & 0x1f;
    let val = match ai {
        0..=23 => u64::from(ai),
        24 => {
            let v = *buf.get(*pos)?;
            *pos += 1;
            u64::from(v)
        }
        25 => {
            let slice = buf.get(*pos..*pos + 2)?;
            *pos += 2;
            u64::from(u16::from_be_bytes(slice.try_into().ok()?))
        }
        26 => {
            let slice = buf.get(*pos..*pos + 4)?;
            *pos += 4;
            u64::from(u32::from_be_bytes(slice.try_into().ok()?))
        }
        27 => {
            let slice = buf.get(*pos..*pos + 8)?;
            *pos += 8;
            u64::from_be_bytes(slice.try_into().ok()?)
        }
        _ => return None,
    };
    Some((major, val))
}

fn cbor_decode_one(buf: &[u8], pos: &mut usize) -> Option<CborVal> {
    let (major, val) = cbor_read_head(buf, pos)?;
    match major {
        0 => Some(CborVal::Uint(val)),
        1 => Some(CborVal::Nint(-1i64 - (val as i64))),
        2 => {
            let len = val as usize;
            let slice = buf.get(*pos..*pos + len)?;
            *pos += len;
            Some(CborVal::Bytes(slice.to_vec()))
        }
        3 => {
            let len = val as usize;
            let slice = buf.get(*pos..*pos + len)?;
            *pos += len;
            Some(CborVal::Text(String::from_utf8_lossy(slice).into_owned()))
        }
        4 => {
            let count = val as usize;
            let mut arr = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                arr.push(cbor_decode_one(buf, pos)?);
            }
            Some(CborVal::Array(arr))
        }
        5 => {
            let count = val as usize;
            let mut entries = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                let k = match cbor_decode_one(buf, pos)? {
                    CborVal::Uint(u) => u,
                    CborVal::Nint(n) => (n as u32) as u64,
                    _ => 0,
                };
                let v = cbor_decode_one(buf, pos)?;
                entries.push((k, v));
            }
            Some(CborVal::Map(entries))
        }
        6 => cbor_decode_one(buf, pos),
        7 => match val {
            20 => Some(CborVal::Bool(false)),
            21 => Some(CborVal::Bool(true)),
            _ => Some(CborVal::Null),
        },
        _ => None,
    }
}

fn cbor_decode_map(buf: &[u8]) -> Vec<(u64, CborVal)> {
    let mut pos = 0;
    match cbor_decode_one(buf, &mut pos) {
        Some(CborVal::Map(m)) => m,
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust AES-256-GCM (FIPS 197 + SP 800-38D)
// ---------------------------------------------------------------------------

#[rustfmt::skip]
const AES_SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

fn xtime(a: u8) -> u8 {
    (a << 1) ^ if (a & 0x80) != 0 { 0x1b } else { 0x00 }
}

fn aes256_expand_key(key: &[u8; 32]) -> [u32; 60] {
    let mut w = [0u32; 60];
    for i in 0..8 {
        w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    let rcon: [u32; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];
    for i in 8..60 {
        let mut t = w[i - 1];
        if i % 8 == 0 {
            t = t.rotate_left(8);
            let b = t.to_be_bytes();
            t = u32::from_be_bytes([
                AES_SBOX[b[0] as usize],
                AES_SBOX[b[1] as usize],
                AES_SBOX[b[2] as usize],
                AES_SBOX[b[3] as usize],
            ]) ^ (rcon[i / 8 - 1] << 24);
        } else if i % 8 == 4 {
            let b = t.to_be_bytes();
            t = u32::from_be_bytes([
                AES_SBOX[b[0] as usize],
                AES_SBOX[b[1] as usize],
                AES_SBOX[b[2] as usize],
                AES_SBOX[b[3] as usize],
            ]);
        }
        w[i] = w[i - 8] ^ t;
    }
    w
}

fn aes256_encrypt_block(rk: &[u32; 60], block: &[u8; 16]) -> [u8; 16] {
    let mut s = *block;
    let add_rk = |st: &mut [u8; 16], round: usize| {
        for c in 0..4 {
            let k = rk[round * 4 + c].to_be_bytes();
            for r in 0..4 {
                st[c * 4 + r] ^= k[r];
            }
        }
    };
    add_rk(&mut s, 0);
    for round in 1..=14 {
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        let t = s;
        s[1] = t[5];
        s[5] = t[9];
        s[9] = t[13];
        s[13] = t[1];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[15];
        s[7] = t[3];
        s[11] = t[7];
        s[15] = t[11];
        if round < 14 {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let u = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= u ^ xtime(a0 ^ a1);
                s[i + 1] ^= u ^ xtime(a1 ^ a2);
                s[i + 2] ^= u ^ xtime(a2 ^ a3);
                s[i + 3] ^= u ^ xtime(a3 ^ a0);
            }
        }
        add_rk(&mut s, round);
    }
    s
}

fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = (v & 1) != 0;
        v >>= 1;
        if lsb {
            v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y = 0u128;
    for chunk in aad.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(blk), h);
    }
    for chunk in ct.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(blk), h);
    }
    let mut len_blk = [0u8; 16];
    len_blk[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..16].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    y = gf128_mul(y ^ u128::from_be_bytes(len_blk), h);
    y.to_be_bytes()
}

fn aes256_gcm_encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let rk = aes256_expand_key(key);
    let h = u128::from_be_bytes(aes256_encrypt_block(&rk, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let s0 = aes256_encrypt_block(&rk, &j0);

    let mut ct = Vec::with_capacity(pt.len() + 16);
    let mut ctr = 2u32;
    for chunk in pt.chunks(16) {
        let mut cb = j0;
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let ks = aes256_encrypt_block(&rk, &cb);
        for (i, &b) in chunk.iter().enumerate() {
            ct.push(b ^ ks[i]);
        }
    }
    let tag_raw = ghash(h, aad, &ct);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = tag_raw[i] ^ s0[i];
    }
    ct.extend_from_slice(&tag);
    ct
}

fn aes256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
    tag_len: usize,
) -> Option<Vec<u8>> {
    if ct_and_tag.len() < tag_len || tag_len == 0 || tag_len > 16 {
        return None;
    }
    let ct = &ct_and_tag[..ct_and_tag.len() - tag_len];
    let given_tag = &ct_and_tag[ct.len()..];
    let rk = aes256_expand_key(key);
    let h = u128::from_be_bytes(aes256_encrypt_block(&rk, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let s0 = aes256_encrypt_block(&rk, &j0);
    let tag_raw = ghash(h, aad, ct);
    let mut expected_tag = [0u8; 16];
    for i in 0..16 {
        expected_tag[i] = tag_raw[i] ^ s0[i];
    }
    let mut diff = 0u8;
    for i in 0..tag_len {
        diff |= expected_tag[i] ^ given_tag[i];
    }
    if diff != 0 {
        return None;
    }

    let mut pt = Vec::with_capacity(ct.len());
    let mut ctr = 2u32;
    for chunk in ct.chunks(16) {
        let mut cb = j0;
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let ks = aes256_encrypt_block(&rk, &cb);
        for (i, &b) in chunk.iter().enumerate() {
            pt.push(b ^ ks[i]);
        }
    }
    Some(pt)
}

// ---------------------------------------------------------------------------
// Attestation Signer Bundle (Keybox XML / Fallback CA / HostBridgeStrongBox)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct LoadedCaChain {
    signer: SigningKey,
    issuer_dn_der: Vec<u8>,
    cert_chain_der: Vec<Vec<u8>>,
}

/// Runtime configuration for `Sm8750KeyMintTa`, populated from container identity,
/// Verified Boot state, optional `keybox.xml`, and optional `HostBridgeStrongBox`.
#[derive(Clone, Debug)]
pub struct KeyMintConfig {
    pub container_seed: [u8; 32],
    pub os_version: u32,
    pub os_patchlevel: u32,
    pub vendor_patchlevel: u32,
    pub boot_patchlevel: u32,
    pub device_locked: bool,
    pub verified_boot_state: u32, // 0 = Verified (Green)
    pub verified_boot_key: [u8; 32],
    pub verified_boot_hash: [u8; 32],
    pub keybox_xml: Option<String>,
    pub host_strongbox_sock: Option<String>,
}

const DEFAULT_BOOT_PATCHLEVEL: u32 = 20261105;

impl Default for KeyMintConfig {
    fn default() -> Self {
        let default_hash = sha256(b"silicavm-verified-boot-green-vbmeta-v1");
        Self {
            container_seed: sha256(b"silicavm-default-container-seed-v1"),
            os_version: 170000,
            os_patchlevel: 202611,
            vendor_patchlevel: DEFAULT_BOOT_PATCHLEVEL,
            boot_patchlevel: DEFAULT_BOOT_PATCHLEVEL,
            device_locked: true,
            verified_boot_state: 0,
            verified_boot_key: default_hash,
            verified_boot_hash: default_hash,
            keybox_xml: None,
            host_strongbox_sock: None,
        }
    }
}

impl KeyMintConfig {
    /// Load KeyMint runtime configuration from SilicaVM environment variables so keys
    /// persist across container reboots and RootOfTrust matches `/proc/cmdline`.
    pub fn from_env() -> Self {
        let mut cfg = Self::default();

        // Derive persistent container seed from SILICAVM_SEED + SILICAVM_SERIAL
        let seed_env = std::env::var("SILICAVM_SEED").unwrap_or_else(|_| "0".to_string());
        let serial_env =
            std::env::var("SILICAVM_SERIAL").unwrap_or_else(|_| "SVMD00000001".to_string());
        let mut seed_input = Vec::new();
        seed_input.extend_from_slice(b"silicavm-keymint-container-v1:");
        seed_input.extend_from_slice(seed_env.as_bytes());
        seed_input.push(b':');
        seed_input.extend_from_slice(serial_env.as_bytes());
        cfg.container_seed = sha256(&seed_input);

        if let Ok(hex) = std::env::var("SILICAVM_VBMETA_DIGEST") {
            if let Some(digest) = parse_hex_32(hex.trim()) {
                cfg.verified_boot_hash = digest;
                cfg.verified_boot_key = digest;
            }
        }
        if let Ok(hex) = std::env::var("SILICAVM_VERIFIED_BOOT_KEY") {
            if let Some(vk) = parse_hex_32(hex.trim()) {
                cfg.verified_boot_key = vk;
            }
        }
        if std::env::var("SILICAVM_BRINGUP_LOGCAT")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
        {
            cfg.device_locked = false;
            cfg.verified_boot_state = 2; // Unverified / Orange in debug logcat mode only
        }
        if let Ok(v) = std::env::var("SILICAVM_OS_VERSION") {
            if let Ok(parsed) = v.trim().parse::<u32>() {
                cfg.os_version = parsed;
            }
        }
        if let Ok(v) = std::env::var("SILICAVM_OS_PATCHLEVEL") {
            if let Ok(parsed) = v.trim().parse::<u32>() {
                cfg.os_patchlevel = parsed;
            }
        }
        if let Ok(v) = std::env::var("SILICAVM_VENDOR_PATCHLEVEL") {
            if let Ok(parsed) = v.trim().parse::<u32>() {
                cfg.vendor_patchlevel = parsed;
            }
        }
        if let Ok(v) = std::env::var("SILICAVM_BOOT_PATCHLEVEL") {
            if let Ok(parsed) = v.trim().parse::<u32>() {
                cfg.boot_patchlevel = parsed;
            }
        }

        // Load local keybox.xml if configured (SILICAVM_KEYBOX_PATH, SILICAVM_KEYBOX,
        // or SILICAVM_KEYBOX_DIR/keybox.xml)
        let keybox_path = std::env::var("SILICAVM_KEYBOX_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("SILICAVM_KEYBOX")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                std::env::var("SILICAVM_KEYBOX_DIR")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(|dir| format!("{}/keybox.xml", dir.trim_end_matches('/')))
            });
        if let Some(path) = keybox_path {
            if let Ok(xml) = std::fs::read_to_string(&path) {
                cfg.keybox_xml = Some(xml);
            }
        }

        if let Ok(sock) = std::env::var("SILICAVM_STRONGBOX_SOCK") {
            if !sock.trim().is_empty() {
                cfg.host_strongbox_sock = Some(sock.trim().to_string());
            }
        }

        cfg
    }
}

fn parse_hex_32(hex: &str) -> Option<[u8; 32]> {
    let h = hex.strip_prefix("0x").unwrap_or(hex);
    if h.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Stateful KeyMint v3 TA (`keymaster64`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum KeyMaterial {
    Symmetric([u8; 32]),
    EcP256([u8; 32]),
    Rsa(Box<RsaKeyPair>),
    HostBridged {
        host_blob: Vec<u8>,
        spki_der: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
struct ActiveOperation {
    purpose: u32,
    algorithm: u32,
    digest: u32,
    padding: u32,
    key_material: KeyMaterial,
    nonce: [u8; 12],
    tag_len_bytes: usize,
    aad: Vec<u8>,
    input: Vec<u8>,
    emitted_ct_len: usize,
    decrypted_and_verified: bool,
}

pub struct Sm8750KeyMintTa {
    os_version: u32,
    os_patchlevel: u32,
    vendor_patchlevel: u32,
    boot_patchlevel: u32,
    device_locked: bool,
    verified_boot_state: u32,
    verified_boot_key: [u8; 32],
    verified_boot_hash: [u8; 32],
    master_key: [u8; 32],
    shared_hmac_key: [u8; 32],
    hmac_nonce: [u8; 32],
    prng_state: u64,
    next_op_handle: u64,
    ops: BTreeMap<u64, ActiveOperation>,
    ec_ca: Option<LoadedCaChain>,
    rsa_ca: Option<LoadedCaChain>,
    keybox_loaded_ec: bool,
    keybox_loaded_rsa: bool,
    fallback_seed: [u8; 32],
    host_strongbox_sock: Option<String>,
}

impl Default for Sm8750KeyMintTa {
    fn default() -> Self {
        Self::from_config(KeyMintConfig::from_env())
    }
}

impl Sm8750KeyMintTa {
    /// Construct a KeyMint v3 TA with explicit configuration (container seed,
    /// Verified Boot RootOfTrust, optional `keybox.xml`, optional host StrongBox socket).
    pub fn from_config(cfg: KeyMintConfig) -> Self {
        let master_key = hkdf_sha256_32(
            b"silicavm-keymint-master-v1",
            &cfg.container_seed,
            b"keyblob-wrapping-key",
        );
        let shared_hmac_key = hkdf_sha256_32(
            b"silicavm-keymint-hmac-v1",
            &cfg.container_seed,
            b"shared-hmac-key",
        );
        let hmac_nonce = hkdf_sha256_32(
            b"silicavm-keymint-nonce-v1",
            &cfg.container_seed,
            b"hmac-sharing-nonce",
        );
        let prng_bytes = hkdf_sha256_32(
            b"silicavm-keymint-prng-v1",
            &cfg.container_seed,
            b"session-prng",
        );
        let mut os_ent = [0u8; 8];
        let _ = read_os_urandom(&mut os_ent);
        let prng_state = u64::from_le_bytes(prng_bytes[0..8].try_into().unwrap())
            ^ u64::from_le_bytes(os_ent)
            ^ 0x511c_a830_2026_1101;

        let mut ta = Self {
            os_version: cfg.os_version,
            os_patchlevel: cfg.os_patchlevel,
            vendor_patchlevel: cfg.vendor_patchlevel,
            boot_patchlevel: cfg.boot_patchlevel,
            device_locked: cfg.device_locked,
            verified_boot_state: cfg.verified_boot_state,
            verified_boot_key: cfg.verified_boot_key,
            verified_boot_hash: cfg.verified_boot_hash,
            master_key,
            shared_hmac_key,
            hmac_nonce,
            prng_state,
            next_op_handle: 0x1001,
            ops: BTreeMap::new(),
            ec_ca: None,
            rsa_ca: None,
            keybox_loaded_ec: false,
            keybox_loaded_rsa: false,
            fallback_seed: cfg.container_seed,
            host_strongbox_sock: cfg.host_strongbox_sock,
        };

        if let Some(ref xml) = cfg.keybox_xml {
            match ta.load_keybox_xml(xml) {
                Ok(()) => eprintln!(
                    "[keymint] loaded private keybox.xml (ec={}, rsa={})",
                    ta.keybox_loaded_ec, ta.keybox_loaded_rsa
                ),
                Err(e) => eprintln!("[keymint] failed to load keybox.xml: {e}"),
            }
        }
        ta
    }

    /// Parse and install a `keybox.xml` bundle for ECDSA and/or RSA hardware attestation.
    pub fn load_keybox_xml(&mut self, xml: &str) -> Result<(), String> {
        let parsed = ParsedKeybox::parse_xml(xml)?;
        if let Some(entry) = parsed.entry_for(KeyboxAlgorithm::Ecdsa) {
            if let Ok(chain) = load_ca_chain_from_pem(
                &entry.private_key_pem,
                &entry.certificate_chain_pem,
            ) {
                self.ec_ca = Some(chain);
                self.keybox_loaded_ec = true;
            }
        }
        if let Some(entry) = parsed.entry_for(KeyboxAlgorithm::Rsa) {
            if let Ok(chain) = load_ca_chain_from_pem(
                &entry.private_key_pem,
                &entry.certificate_chain_pem,
            ) {
                self.rsa_ca = Some(chain);
                self.keybox_loaded_rsa = true;
            }
        }
        if self.ec_ca.is_none() && self.rsa_ca.is_none() {
            return Err("keybox XML had no parseable ECDSA or RSA signing keys".to_string());
        }
        Ok(())
    }

    pub fn has_keybox_ec(&self) -> bool {
        self.keybox_loaded_ec
    }

    pub fn has_keybox_rsa(&self) -> bool {
        self.keybox_loaded_rsa
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.prng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.prng_state = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        self.prng_state
    }

    fn fill_random(&mut self, dst: &mut [u8]) {
        // Always prefer OS CSPRNG (/dev/urandom) so AES-256-GCM wrapping nonces and
        // asymmetric keys never repeat across VM reboots.
        if read_os_urandom(dst) {
            return;
        }
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn frame_cbor_rsp(status: i32, cbor: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + cbor.len());
        out.extend_from_slice(&status.to_le_bytes());
        out.extend_from_slice(&(cbor.len() as u32).to_le_bytes());
        out.extend_from_slice(cbor);
        out
    }

    fn frame_status_only(status: i32) -> Vec<u8> {
        status.to_le_bytes().to_vec()
    }

    fn ensure_ec_ca(&mut self) -> Result<LoadedCaChain, String> {
        if let Some(ref ca) = self.ec_ca {
            return Ok(ca.clone());
        }
        let (signer, cert, dn) = build_fallback_ec_ca(&self.fallback_seed)?;
        let chain = LoadedCaChain {
            signer,
            issuer_dn_der: dn,
            cert_chain_der: vec![cert],
        };
        self.ec_ca = Some(chain.clone());
        Ok(chain)
    }

    fn ensure_rsa_ca(&mut self) -> Result<LoadedCaChain, String> {
        if let Some(ref ca) = self.rsa_ca {
            return Ok(ca.clone());
        }
        let (signer, cert, dn) = build_fallback_rsa_ca(&self.fallback_seed)?;
        let chain = LoadedCaChain {
            signer,
            issuer_dn_der: dn,
            cert_chain_der: vec![cert],
        };
        self.rsa_ca = Some(chain.clone());
        Ok(chain)
    }

    /// Build a Qualcomm `parseKeyBlob`-compatible CBOR array wrapped with our persistent
    /// container `master_key` (AES-256-GCM authenticated over `characteristics_cbor`):
    ///   `[0x4b4d4b44 ("KMKD"), version=3, flags=2, characteristics_cbor_bstr, nonce_12B || gcm_ct_tag]`
    fn build_key_blob(
        &mut self,
        requested_params: &[(u64, CborVal)],
        raw_key: &[u8],
        origin: u64,
    ) -> Vec<u8> {
        self.build_key_blob_with_flags(
            requested_params,
            raw_key,
            origin,
            KEY_BLOB_FLAGS_GCM_WRAPPED,
        )
    }

    fn build_key_blob_with_flags(
        &mut self,
        requested_params: &[(u64, CborVal)],
        raw_key: &[u8],
        origin: u64,
        flags: u64,
    ) -> Vec<u8> {
        let mut tee_params: Vec<(u64, CborVal)> = Vec::new();
        for (k, v) in requested_params {
            // `KeymasterSerialize::parseKeyParam` accepts tag types 1..=7 and 0xA,
            // rejecting type 0, 8 (BIGNUM), and 9 (BYTES).
            let tag_type = (*k >> 28) & 0xf;
            if *k <= u64::from(u32::MAX) && matches!(tag_type, 1..=7 | 0xa) {
                tee_params.push((*k, v.clone()));
            }
        }
        if !tee_params.iter().any(|(k, _)| *k == u64::from(KM_TAG_ORIGIN)) {
            tee_params.push((u64::from(KM_TAG_ORIGIN), CborVal::Uint(origin)));
        }
        if !tee_params
            .iter()
            .any(|(k, _)| *k == u64::from(KM_TAG_OS_VERSION))
        {
            tee_params.push((
                u64::from(KM_TAG_OS_VERSION),
                CborVal::Uint(u64::from(self.os_version)),
            ));
        }
        if !tee_params
            .iter()
            .any(|(k, _)| *k == u64::from(KM_TAG_OS_PATCHLEVEL))
        {
            tee_params.push((
                u64::from(KM_TAG_OS_PATCHLEVEL),
                CborVal::Uint(u64::from(self.os_patchlevel)),
            ));
        }
        if !tee_params
            .iter()
            .any(|(k, _)| *k == u64::from(KM_TAG_VENDOR_PATCHLEVEL))
        {
            tee_params.push((
                u64::from(KM_TAG_VENDOR_PATCHLEVEL),
                CborVal::Uint(u64::from(self.vendor_patchlevel)),
            ));
        }
        if !tee_params
            .iter()
            .any(|(k, _)| *k == u64::from(KM_TAG_BOOT_PATCHLEVEL))
        {
            tee_params.push((
                u64::from(KM_TAG_BOOT_PATCHLEVEL),
                CborVal::Uint(u64::from(self.boot_patchlevel)),
            ));
        }

        let chars_cbor = cbor_to_bytes(&CborVal::Map(vec![
            (1, CborVal::Map(tee_params)),
            (0, CborVal::Map(Vec::new())),
        ]));

        let mut wrap_nonce = [0u8; 12];
        self.fill_random(&mut wrap_nonce);
        let wrapped = aes256_gcm_encrypt(&self.master_key, &wrap_nonce, &chars_cbor, raw_key);
        let mut payload = Vec::with_capacity(12 + wrapped.len());
        payload.extend_from_slice(&wrap_nonce);
        payload.extend_from_slice(&wrapped);

        cbor_to_bytes(&CborVal::Array(vec![
            CborVal::Uint(KEY_BLOB_MAGIC_KMKD),
            CborVal::Uint(3),
            CborVal::Uint(flags),
            CborVal::Bytes(chars_cbor),
            CborVal::Bytes(payload),
        ]))
    }

    fn make_host_bridge(&self) -> Option<HostBridgeStrongBox> {
        let sock_path = self.host_strongbox_sock.as_ref()?;
        let rot = RootOfTrust::locked_green(
            self.os_version,
            self.os_patchlevel,
            self.verified_boot_hash,
        );
        Some(HostBridgeStrongBox::new(rot, sock_path.clone()))
    }

    /// Attempt to delegate an attested asymmetric key generation to the physical host
    /// KeyMint/StrongBox over SVSB v2 so the private key stays in host hardware and
    /// signatures cryptographically match the returned Google-rooted certificate chain.
    fn try_host_bridge_generate_key(
        &mut self,
        req_map: &[(u64, CborVal)],
        algorithm: u32,
        key_size: u32,
    ) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
        let has_local_kb = match algorithm {
            KM_ALGORITHM_RSA => self.keybox_loaded_rsa,
            _ => self.keybox_loaded_ec,
        };
        if has_local_kb {
            return None;
        }
        let bridge = self.make_host_bridge()?;

        let mut purposes = Vec::new();
        let mut digests = Vec::new();
        let mut paddings = Vec::new();
        let mut ec_curve = if algorithm == KM_ALGORITHM_EC {
            Some(KM_EC_CURVE_P_256)
        } else {
            None
        };
        let mut no_auth_required = false;
        let mut creation_datetime = None;
        let mut challenge: Option<Vec<u8>> = None;
        let mut app_id: Option<Vec<u8>> = None;
        let mut has_app_attest_key = false;

        for (k, v) in req_map {
            match (*k, v) {
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_PURPOSE) => purposes.push(*u as u32),
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_DIGEST) => digests.push(*u as u32),
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_PADDING) => paddings.push(*u as u32),
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_EC_CURVE) => {
                    ec_curve = Some(*u as u32)
                }
                (t, _) if t == u64::from(KM_TAG_NO_AUTH_REQUIRED) => no_auth_required = true,
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_CREATION_DATETIME) => {
                    creation_datetime = Some(*u)
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_ATTESTATION_CHALLENGE) => {
                    challenge = Some(b.clone())
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_ATTESTATION_APPLICATION_ID) => {
                    app_id = Some(b.clone())
                }
                (CBOR_KEY_ATTEST_KEY_MAP, CborVal::Map(ak_map)) => {
                    for (ak, av) in ak_map {
                        if *ak == CBOR_KEY_KEY_BLOB {
                            if let CborVal::Bytes(b) = av {
                                if !b.is_empty() {
                                    has_app_attest_key = true;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // Only bridge attested keys without caller-provided ATTEST_KEY (and not ATTEST_KEY generation)
        if has_app_attest_key || purposes.contains(&KM_PURPOSE_ATTEST_KEY) {
            return None;
        }
        let challenge_bytes = challenge?;
        if challenge_bytes.is_empty() {
            return None;
        }

        let req = HostKeyGenRequest {
            algorithm,
            key_size,
            ec_curve,
            purposes,
            digests,
            paddings,
            challenge: challenge_bytes,
            app_id: app_id.unwrap_or_default(),
            no_auth_required,
            creation_datetime_ms: creation_datetime,
        };

        match bridge.generate_attested_key(&req) {
            Ok(resp) if !resp.key_blob.is_empty() && !resp.cert_chain_der.is_empty() => {
                let spki_der = resp
                    .cert_chain_der
                    .first()
                    .and_then(|leaf| extract_x509_spki_der(leaf).ok())
                    .unwrap_or_default();
                let mut packed = Vec::with_capacity(
                    HOST_BRIDGED_INNER_MAGIC.len() + 8 + resp.key_blob.len() + spki_der.len(),
                );
                packed.extend_from_slice(HOST_BRIDGED_INNER_MAGIC);
                packed.extend_from_slice(&(resp.key_blob.len() as u32).to_le_bytes());
                packed.extend_from_slice(&resp.key_blob);
                packed.extend_from_slice(&(spki_der.len() as u32).to_le_bytes());
                packed.extend_from_slice(&spki_der);
                let wrapped_blob = self.build_key_blob(
                    req_map,
                    &packed,
                    0, // KM_ORIGIN_GENERATED
                );
                eprintln!(
                    "[keymint] host-bridge SVSB v2 attested key generated (alg={}, sec_level={}, certs={}, blob={}B, spki={}B)",
                    algorithm,
                    resp.security_level,
                    resp.cert_chain_der.len(),
                    resp.key_blob.len(),
                    spki_der.len()
                );
                Some((wrapped_blob, resp.cert_chain_der))
            }
            Ok(_) => {
                eprintln!("[keymint] host-bridge returned empty key blob or cert chain; falling back");
                None
            }
            Err(e) => {
                eprintln!("[keymint] host-bridge generate_attested_key failed ({e}); falling back");
                None
            }
        }
    }

    fn extract_key_from_blob(&self, blob: &[u8]) -> Option<(KeyMaterial, u32, Vec<u8>)> {
        let mut pos = 0;
        let CborVal::Array(items) = cbor_decode_one(blob, &mut pos)? else {
            return None;
        };
        if items.len() < 5 {
            return None;
        }
        let flags = match &items[2] {
            CborVal::Uint(f) => *f,
            _ => return None,
        };
        let chars_bytes = match &items[3] {
            CborVal::Bytes(b) => b.clone(),
            _ => Vec::new(),
        };
        let payload_bytes = match &items[4] {
            CborVal::Bytes(b) => b.as_slice(),
            _ => return None,
        };

        let raw_bytes: Vec<u8> = if flags == KEY_BLOB_FLAGS_GCM_WRAPPED {
            if payload_bytes.len() < 12 + 16 {
                return None;
            }
            let nonce: [u8; 12] = payload_bytes[..12].try_into().ok()?;
            aes256_gcm_decrypt(&self.master_key, &nonce, &chars_bytes, &payload_bytes[12..], 16)?
        } else if flags == KEY_BLOB_FLAGS_RAW {
            payload_bytes.to_vec()
        } else {
            return None;
        };

        // Determine algorithm from characteristics map (default AES = 32)
        let mut alg = KM_ALGORITHM_AES;
        let chars_map = cbor_decode_map(&chars_bytes);
        for (_, level_val) in chars_map {
            if let CborVal::Map(params) = level_val {
                for (tag, val) in params {
                    if tag == u64::from(KM_TAG_ALGORITHM) {
                        if let CborVal::Uint(a) = val {
                            alg = a as u32;
                        }
                    }
                }
            }
        }

        if raw_bytes.starts_with(HOST_BRIDGED_INNER_MAGIC) {
            let body = &raw_bytes[HOST_BRIDGED_INNER_MAGIC.len()..];
            if body.len() < 8 {
                return None;
            }
            let hb_len = u32::from_le_bytes(body[0..4].try_into().ok()?) as usize;
            let spki_off = 4usize.checked_add(hb_len)?;
            if body.len() < spki_off.checked_add(4)? {
                return None;
            }
            let host_blob = body[4..spki_off].to_vec();
            let spki_len =
                u32::from_le_bytes(body[spki_off..spki_off + 4].try_into().ok()?) as usize;
            let spki_end = spki_off + 4 + spki_len;
            if body.len() < spki_end {
                return None;
            }
            let spki_der = body[spki_off + 4..spki_end].to_vec();
            return Some((KeyMaterial::HostBridged { host_blob, spki_der }, alg, chars_bytes));
        }

        let km = match alg {
            KM_ALGORITHM_EC => {
                if raw_bytes.len() < 32 {
                    return None;
                }
                let mut d = [0u8; 32];
                d.copy_from_slice(&raw_bytes[..32]);
                KeyMaterial::EcP256(d)
            }
            KM_ALGORITHM_RSA => {
                let kp = RsaKeyPair::from_pkcs1_der(&raw_bytes).ok()?;
                KeyMaterial::Rsa(Box::new(kp))
            }
            _ => {
                if raw_bytes.len() < 32 {
                    return None;
                }
                let mut k = [0u8; 32];
                k.copy_from_slice(&raw_bytes[..32]);
                KeyMaterial::Symmetric(k)
            }
        };
        Some((km, alg, chars_bytes))
    }

    fn build_asymmetric_cert_chain(
        &mut self,
        req_map: &[(u64, CborVal)],
        key_material: &KeyMaterial,
        algorithm: u32,
        origin: u32,
    ) -> Result<Vec<Vec<u8>>, String> {
        let subject_pub = match key_material {
            KeyMaterial::EcP256(d) => {
                let pub_u = p256_public_from_private(d)
                    .ok_or_else(|| "invalid generated EC P-256 key".to_string())?;
                PublicKey::EcP256(pub_u)
            }
            KeyMaterial::Rsa(kp) => PublicKey::Rsa {
                n: kp.n.clone(),
                e: kp.e.clone(),
            },
            KeyMaterial::Symmetric(_) | KeyMaterial::HostBridged { .. } => return Ok(Vec::new()),
        };

        let mut purposes = Vec::new();
        let mut digests = Vec::new();
        let mut paddings = Vec::new();
        let mut key_size = match key_material {
            KeyMaterial::EcP256(_) => 256u32,
            KeyMaterial::Rsa(kp) => (kp.modulus_bytes() * 8) as u32,
            KeyMaterial::Symmetric(_) | KeyMaterial::HostBridged { .. } => 256u32,
        };
        let mut ec_curve = if algorithm == KM_ALGORITHM_EC {
            Some(KM_EC_CURVE_P_256)
        } else {
            None
        };
        let mut rsa_pub_exp = if algorithm == KM_ALGORITHM_RSA {
            Some(65537u64)
        } else {
            None
        };
        let mut no_auth_required = false;
        let mut creation_datetime = None;
        let mut challenge: Option<Vec<u8>> = None;
        let mut app_id: Option<Vec<u8>> = None;
        let mut att_brand: Option<Vec<u8>> = None;
        let mut att_device: Option<Vec<u8>> = None;
        let mut att_product: Option<Vec<u8>> = None;
        let mut att_serial: Option<Vec<u8>> = None;
        let mut att_imei: Option<Vec<u8>> = None;
        let mut att_mfr: Option<Vec<u8>> = None;
        let mut att_model: Option<Vec<u8>> = None;
        let mut cert_serial: Vec<u8> = vec![0x01];
        let mut cert_subject_dn: Vec<u8> = der_cn_dn("Android Keystore Key");
        let mut not_before = "240101000000Z".to_string();
        let mut not_after = "491231235959Z".to_string();

        // Check for optional caller-supplied attestation key (`0x33`)
        let mut app_attest_key_blob: Option<Vec<u8>> = None;
        let mut app_attest_issuer_dn: Option<Vec<u8>> = None;

        for (k, v) in req_map {
            match (*k, v) {
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_PURPOSE) => purposes.push(*u),
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_KEY_SIZE) => key_size = *u as u32,
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_DIGEST) => digests.push(*u),
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_PADDING) => paddings.push(*u),
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_EC_CURVE) => {
                    ec_curve = Some(*u as u32)
                }
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_RSA_PUBLIC_EXPONENT) => {
                    rsa_pub_exp = Some(*u)
                }
                (t, _) if t == u64::from(KM_TAG_NO_AUTH_REQUIRED) => no_auth_required = true,
                (t, CborVal::Uint(u)) if t == u64::from(KM_TAG_CREATION_DATETIME) => {
                    creation_datetime = Some(*u)
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_ATTESTATION_CHALLENGE) => {
                    challenge = Some(b.clone())
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_ATTESTATION_APPLICATION_ID) => {
                    app_id = Some(b.clone())
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_ATTESTATION_ID_BRAND) => {
                    att_brand = Some(b.clone())
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_ATTESTATION_ID_DEVICE) => {
                    att_device = Some(b.clone())
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_ATTESTATION_ID_PRODUCT) => {
                    att_product = Some(b.clone())
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_ATTESTATION_ID_SERIAL) => {
                    att_serial = Some(b.clone())
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_ATTESTATION_ID_IMEI) => {
                    att_imei = Some(b.clone())
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_ATTESTATION_ID_MANUFACTURER) => {
                    att_mfr = Some(b.clone())
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_ATTESTATION_ID_MODEL) => {
                    att_model = Some(b.clone())
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_CERTIFICATE_SERIAL) && !b.is_empty() => {
                    cert_serial = b.clone()
                }
                (t, CborVal::Bytes(b)) if t == u64::from(KM_TAG_CERTIFICATE_SUBJECT) && !b.is_empty() => {
                    cert_subject_dn = b.clone()
                }
                (CBOR_KEY_NOT_BEFORE_TM, CborVal::Array(arr)) => {
                    if let Some(s) = format_tztm_array(arr) {
                        not_before = s;
                    }
                }
                (CBOR_KEY_NOT_AFTER_TM, CborVal::Array(arr)) => {
                    if let Some(s) = format_tztm_array(arr) {
                        not_after = s;
                    }
                }
                (CBOR_KEY_ATTEST_KEY_MAP, CborVal::Map(ak_map)) => {
                    for (ak, av) in ak_map {
                        match (*ak, av) {
                            (CBOR_KEY_KEY_BLOB, CborVal::Bytes(b)) if !b.is_empty() => {
                                app_attest_key_blob = Some(b.clone());
                            }
                            (CBOR_KEY_ISSUER_SUBJECT, CborVal::Bytes(b)) if !b.is_empty() => {
                                app_attest_issuer_dn = Some(b.clone());
                            }
                            (t, CborVal::Bytes(b))
                                if t == u64::from(KM_TAG_ATTESTATION_CHALLENGE) =>
                            {
                                challenge = Some(b.clone());
                            }
                            (t, CborVal::Bytes(b))
                                if t == u64::from(KM_TAG_ATTESTATION_APPLICATION_ID) =>
                            {
                                app_id = Some(b.clone());
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }

        let is_attest_key = purposes.contains(&u64::from(KM_PURPOSE_ATTEST_KEY));
        let key_usage_byte = if is_attest_key {
            0x04 // keyCertSign
        } else if purposes.contains(&u64::from(KM_PURPOSE_ENCRYPT))
            || purposes.contains(&u64::from(KM_PURPOSE_DECRYPT))
        {
            0xa0 // digitalSignature | keyEncipherment
        } else {
            0x80 // digitalSignature
        };

        let Some(challenge_bytes) = challenge else {
            // Non-attested asymmetric key: self-signed X.509 v3 leaf cert
            let self_signer = match key_material {
                KeyMaterial::EcP256(d) => SigningKey::ec_p256_from_priv(*d)?,
                KeyMaterial::Rsa(kp) => SigningKey::Rsa(kp.clone()),
                KeyMaterial::Symmetric(_) | KeyMaterial::HostBridged { .. } => return Ok(Vec::new()),
            };
            let leaf = build_x509_v3_cert(
                &subject_pub,
                &self_signer,
                &cert_subject_dn,
                &cert_subject_dn,
                &cert_serial,
                &not_before,
                &not_after,
                key_usage_byte,
                is_attest_key,
                None,
            )?;
            return Ok(vec![leaf]);
        };

        // Attested key: build KeyMint v3 KeyDescription (OID 1.3.6.1.4.1.11129.2.1.17)
        let att_desc = build_key_attestation_description_der(&AttestationExtensionParams {
            attestation_version: 300,
            security_level: 1, // TrustedEnvironment
            challenge: challenge_bytes.clone(),
            unique_id: Vec::new(),
            purposes,
            algorithm,
            key_size,
            digests,
            paddings,
            ec_curve,
            rsa_pub_exp,
            no_auth_required,
            creation_datetime_ms: creation_datetime,
            origin,
            verified_boot_key: self.verified_boot_key,
            device_locked: self.device_locked,
            verified_boot_state: self.verified_boot_state,
            verified_boot_hash: self.verified_boot_hash,
            os_version: self.os_version,
            os_patchlevel: self.os_patchlevel,
            vendor_patchlevel: self.vendor_patchlevel,
            boot_patchlevel: self.boot_patchlevel,
            attestation_app_id: app_id.clone(),
            attestation_id_brand: att_brand,
            attestation_id_device: att_device,
            attestation_id_product: att_product,
            attestation_id_serial: att_serial,
            attestation_id_imei: att_imei,
            attestation_id_manufacturer: att_mfr,
            attestation_id_model: att_model,
        });

        // Priority 1: Application-supplied ATTEST_KEY (CBOR map 0x33)
        if let Some(ref ak_blob) = app_attest_key_blob {
            if let Some((ak_km, _, _)) = self.extract_key_from_blob(ak_blob) {
                let ak_signer = match ak_km {
                    KeyMaterial::EcP256(d) => Some(SigningKey::ec_p256_from_priv(d)?),
                    KeyMaterial::Rsa(kp) => Some(SigningKey::Rsa(kp)),
                    KeyMaterial::Symmetric(_) | KeyMaterial::HostBridged { .. } => None,
                };
                if let Some(signer) = ak_signer {
                    let issuer = app_attest_issuer_dn
                        .unwrap_or_else(|| der_cn_dn("Android Keystore Key"));
                    let leaf = build_x509_v3_cert(
                        &subject_pub,
                        &signer,
                        &issuer,
                        &cert_subject_dn,
                        &cert_serial,
                        &not_before,
                        &not_after,
                        key_usage_byte,
                        is_attest_key,
                        Some(&att_desc),
                    )?;
                    // Per KeyMint spec, ATTEST_KEY returns ONLY the single leaf cert
                    return Ok(vec![leaf]);
                }
            }
        }

        // Priority 2: Locked-bootloader HostBridgeStrongBox v1 fallback (when configured & no local keybox)
        if let Some(ref sock_path) = self.host_strongbox_sock {
            let has_local_kb = match algorithm {
                KM_ALGORITHM_RSA => self.keybox_loaded_rsa,
                _ => self.keybox_loaded_ec,
            };
            if !has_local_kb {
                let rot = RootOfTrust::locked_green(
                    self.os_version,
                    self.os_patchlevel,
                    self.verified_boot_hash,
                );
                let bridge = HostBridgeStrongBox::new(rot, sock_path.clone());
                let kb_algo = if algorithm == KM_ALGORITHM_RSA {
                    KeyboxAlgorithm::Rsa
                } else {
                    KeyboxAlgorithm::Ecdsa
                };
                if let Ok(raw_chain) = bridge.attest_der_chain(&AttestationRequest {
                    algorithm: kb_algo,
                    challenge: challenge_bytes,
                    app_id: app_id.unwrap_or_default(),
                }) {
                    if !raw_chain.is_empty() {
                        return Ok(raw_chain);
                    }
                }
            }
        }

        // Priority 3: Loaded keybox.xml chain (or deterministic fallback TEE CA)
        let is_keybox = match algorithm {
            KM_ALGORITHM_RSA => self.keybox_loaded_rsa,
            _ => self.keybox_loaded_ec,
        };
        let ca = if algorithm == KM_ALGORITHM_RSA {
            self.ensure_rsa_ca()?
        } else {
            self.ensure_ec_ca()?
        };
        let leaf = build_x509_v3_cert(
            &subject_pub,
            &ca.signer,
            &ca.issuer_dn_der,
            &cert_subject_dn,
            &cert_serial,
            &not_before,
            &not_after,
            key_usage_byte,
            is_attest_key,
            Some(&att_desc),
        )?;
        let mut chain = Vec::with_capacity(1 + ca.cert_chain_der.len());
        chain.push(leaf);
        chain.extend(ca.cert_chain_der);
        eprintln!(
            "[keymint] {} attested cert signed (alg={}, certs={}, os_ver={}, os_pl={}, vendor_pl={}, boot_pl={}, locked={}, vb_state={})",
            if is_keybox { "emu-keybox" } else { "fallback-ca" },
            algorithm,
            chain.len(),
            self.os_version,
            self.os_patchlevel,
            self.vendor_patchlevel,
            self.boot_patchlevel,
            self.device_locked,
            self.verified_boot_state
        );
        Ok(chain)
    }

    /// Encode KeyMint v3 `getRootOfTrust` COSE_Mac0 CBOR payload authenticated with `shared_hmac_key`.
    fn build_cose_mac0_root_of_trust(&self, challenge: &[u8]) -> Vec<u8> {
        // Protected header: { 1 (alg): 5 (HMAC 256/256) }
        let protected = cbor_to_bytes(&CborVal::Map(vec![(1, CborVal::Uint(5))]));
        // KeyMint v3 RootOfTrust CBOR array:
        //   [version=3, verifiedBootKey(bstr), deviceLocked(bool), verifiedBootState(uint), verifiedBootHash(bstr)]
        let rot_payload = cbor_to_bytes(&CborVal::Array(vec![
            CborVal::Uint(3),
            CborVal::Bytes(self.verified_boot_key.to_vec()),
            CborVal::Bool(self.device_locked),
            CborVal::Uint(u64::from(self.verified_boot_state)),
            CborVal::Bytes(self.verified_boot_hash.to_vec()),
        ]));
        // RFC 8152 MAC_structure = ["MAC0", protected, external_aad (= challenge), payload]
        let mac_structure = cbor_to_bytes(&CborVal::Array(vec![
            CborVal::Text("MAC0".to_string()),
            CborVal::Bytes(protected.clone()),
            CborVal::Bytes(challenge.to_vec()),
            CborVal::Bytes(rot_payload.clone()),
        ]));
        let tag = hmac_sha256(&self.shared_hmac_key, &mac_structure);
        cbor_to_bytes(&CborVal::Array(vec![
            CborVal::Bytes(protected),
            CborVal::Map(Vec::new()),
            CborVal::Bytes(rot_payload),
            CborVal::Bytes(tag.to_vec()),
        ]))
    }

    /// Handle a single `keymaster64` command payload (`bi[0]`) and return the
    /// exact response buffer to write into `bo[0]`.
    pub fn handle_command(&mut self, req: &[u8]) -> Vec<u8> {
        if req.len() < 4 {
            return Self::frame_status_only(0);
        }
        let cmd = u32::from_le_bytes(req[0..4].try_into().unwrap());
        let body = &req[4..];

        match cmd {
            CMD_LEGACY_GET_VERSION => {
                let mut out = vec![0u8; 16];
                out[4] = 4;
                out[5] = 1;
                out
            }
            CMD_LEGACY_SET_VERSION
            | CMD_LEGACY_GET_DATE_SUPPORT
            | CMD_KEYMINT_SET_VERSION
            | CMD_KM_EARLY_BOOT_ENDED_A
            | CMD_KM_EARLY_BOOT_ENDED_B
            | CMD_KM_DEVICE_LOCKED_A
            | CMD_KM_DEVICE_LOCKED_B => {
                Self::frame_cbor_rsp(0, &cbor_to_bytes(&CborVal::Map(vec![])))
            }

            CMD_KM_DELETE_KEY => {
                let req_map = cbor_decode_map(body);
                for (k, v) in &req_map {
                    if *k == CBOR_KEY_KEY_BLOB {
                        if let CborVal::Bytes(b) = v {
                            if let Some((KeyMaterial::HostBridged { host_blob, .. }, _, _)) =
                                self.extract_key_from_blob(b)
                            {
                                if let Some(bridge) = self.make_host_bridge() {
                                    let _ = bridge.delete_host_key(&host_blob);
                                }
                            }
                        }
                    }
                }
                Self::frame_cbor_rsp(0, &cbor_to_bytes(&CborVal::Map(vec![])))
            }

            CMD_KEYMINT_GET_HEAP_INFO => {
                let mut out = vec![0u8; 16];
                out[4..8].copy_from_slice(&(512 * 1024u32).to_le_bytes());
                out
            }

            CMD_LEGACY_CONFIGURE => {
                let mut out = vec![0u8; 8];
                out[0..4].copy_from_slice(&0i32.to_le_bytes());
                out
            }

            CMD_KM_CONFIGURE => {
                let req_map = cbor_decode_map(body);
                for (k, v) in &req_map {
                    if *k == u64::from(KM_TAG_OS_VERSION) {
                        if let CborVal::Uint(ver) = v {
                            self.os_version = *ver as u32;
                        }
                    } else if *k == u64::from(KM_TAG_OS_PATCHLEVEL) {
                        if let CborVal::Uint(pl) = v {
                            let raw = *pl as u32;
                            // KeyMint AuthorizationList [706] osPatchLevel MUST be 6-digit YYYYMM.
                            // Some Qualcomm HALs pass 8-digit YYYYMMDD in CMD_KM_CONFIGURE.
                            if raw > 999_999 {
                                self.os_patchlevel = raw / 100;
                                if self.boot_patchlevel == DEFAULT_BOOT_PATCHLEVEL {
                                    self.boot_patchlevel = raw;
                                }
                            } else if raw > 0 {
                                self.os_patchlevel = raw;
                            }
                        }
                    } else if *k == u64::from(KM_TAG_VENDOR_PATCHLEVEL) {
                        if let CborVal::Uint(pl) = v {
                            let raw = *pl as u32;
                            if raw > 0 && raw <= 999_999 {
                                self.vendor_patchlevel = raw * 100 + 1;
                            } else if raw > 0 {
                                self.vendor_patchlevel = raw;
                            }
                        }
                    } else if *k == u64::from(KM_TAG_BOOT_PATCHLEVEL) {
                        if let CborVal::Uint(pl) = v {
                            let raw = *pl as u32;
                            if raw > 0 && raw <= 999_999 {
                                self.boot_patchlevel = raw * 100 + 1;
                            } else if raw > 0 {
                                self.boot_patchlevel = raw;
                            }
                        }
                    }
                }
                eprintln!(
                    "[keymint] configure: os_ver={} os_pl={} vendor_pl={} boot_pl={}",
                    self.os_version, self.os_patchlevel, self.vendor_patchlevel, self.boot_patchlevel
                );
                Self::frame_cbor_rsp(0, &cbor_to_bytes(&CborVal::Map(vec![])))
            }

            CMD_KM_GET_HMAC_SHARING_PARAMS => {
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![
                    (CBOR_KEY_HMAC_SEED, CborVal::Bytes(Vec::new())),
                    (CBOR_KEY_HMAC_NONCE, CborVal::Bytes(self.hmac_nonce.to_vec())),
                ]));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_KM_COMPUTE_SHARED_HMAC | CMD_KM_COMPUTE_SHARED_HMAC_V2 => {
                let check = hmac_sha256(&self.shared_hmac_key, b"KeymasterSharedMacValidation");
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![(
                    CBOR_KEY_HMAC_CHECK,
                    CborVal::Bytes(check.to_vec()),
                )]));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_LEGACY_GET_HMAC_PARAMS => {
                let mut out = vec![0u8; 80];
                out[4..36].copy_from_slice(&[0u8; 32]);
                out[36..68].copy_from_slice(&self.hmac_nonce);
                out
            }

            CMD_LEGACY_COMPUTE_HMAC => {
                let check = hmac_sha256(&self.shared_hmac_key, b"KeymasterSharedMacValidation");
                let mut out = vec![0u8; 40];
                out[4..36].copy_from_slice(&check);
                out
            }

            CMD_KEYMINT_GENERATE_KEY
            | CMD_KM_GENERATE_KEY
            | CMD_KEYMINT_IMPORT_KEY
            | CMD_KM_IMPORT_KEY => {
                let is_import = cmd == CMD_KEYMINT_IMPORT_KEY || cmd == CMD_KM_IMPORT_KEY;
                let req_map = cbor_decode_map(body);

                let mut algorithm = KM_ALGORITHM_AES;
                let mut key_size = 256u32;
                for (k, v) in &req_map {
                    if *k == u64::from(KM_TAG_ALGORITHM) {
                        if let CborVal::Uint(a) = v {
                            algorithm = *a as u32;
                        }
                    } else if *k == u64::from(KM_TAG_KEY_SIZE) {
                        if let CborVal::Uint(sz) = v {
                            key_size = *sz as u32;
                        }
                    }
                }

                // Option B (HostBridgeStrongBox v2): delegate attested asymmetric keygen
                // directly to the physical host KeyMint/StrongBox so private keys never leave
                // host hardware and subsequent SIGN calls match the attested leaf certificate.
                if !is_import && matches!(algorithm, KM_ALGORITHM_EC | KM_ALGORITHM_RSA) {
                    if let Some((key_blob, certs)) =
                        self.try_host_bridge_generate_key(&req_map, algorithm, key_size)
                    {
                        let mut rsp_entries = Vec::with_capacity(2 + certs.len());
                        rsp_entries.push((CBOR_KEY_KEY_BLOB, CborVal::Bytes(key_blob)));
                        rsp_entries.push((CBOR_KEY_CERT_COUNT, CborVal::Uint(certs.len() as u64)));
                        for cert in certs {
                            rsp_entries.push((CBOR_KEY_CERT_ENTRY, CborVal::Bytes(cert)));
                        }
                        let rsp_cbor = cbor_to_bytes(&CborVal::Map(rsp_entries));
                        return Self::frame_cbor_rsp(0, &rsp_cbor);
                    }
                }

                let (raw_bytes, km_enum) = match algorithm {
                    KM_ALGORITHM_EC => {
                        let imported_priv = if is_import {
                            find_imported_key_bytes(&req_map).and_then(|b| {
                                if b.len() == 32 {
                                    let mut d = [0u8; 32];
                                    d.copy_from_slice(b);
                                    Some(d)
                                } else if let Ok(SigningKey::EcP256 { priv_bytes, .. }) =
                                    parse_der_private_key(b)
                                {
                                    Some(priv_bytes)
                                } else {
                                    None
                                }
                            })
                        } else {
                            None
                        };
                        let priv_bytes = match imported_priv {
                            Some(d) => d,
                            None => {
                                let mut rnd = [0u8; 32];
                                self.fill_random(&mut rnd);
                                p256_scalar_from_seed(&rnd)
                            }
                        };
                        (priv_bytes.to_vec(), KeyMaterial::EcP256(priv_bytes))
                    }
                    KM_ALGORITHM_RSA => {
                        let imported_rsa = if is_import {
                            find_imported_key_bytes(&req_map).and_then(|b| {
                                match parse_der_private_key(b) {
                                    Ok(SigningKey::Rsa(kp)) => Some(kp),
                                    _ => None,
                                }
                            })
                        } else {
                            None
                        };
                        let kp = match imported_rsa {
                            Some(k) => k,
                            None => {
                                let mut seed = [0u8; 32];
                                self.fill_random(&mut seed);
                                let bits = if key_size <= 1024 { 1024 } else { 2048 };
                                match RsaKeyPair::generate_from_seed(bits, &seed) {
                                    Ok(k) => Box::new(k),
                                    Err(_) => return Self::frame_cbor_rsp(-1000, &[]),
                                }
                            }
                        };
                        let der = kp.to_pkcs1_der();
                        (der, KeyMaterial::Rsa(kp))
                    }
                    _ => {
                        let mut key_material = [0u8; 32];
                        let mut imported = false;
                        if is_import {
                            if let Some(b) = find_imported_key_bytes(&req_map) {
                                let n = b.len().min(32);
                                key_material[..n].copy_from_slice(&b[..n]);
                                imported = true;
                            }
                        }
                        if !imported {
                            self.fill_random(&mut key_material);
                        }
                        (key_material.to_vec(), KeyMaterial::Symmetric(key_material))
                    }
                };

                let origin = if is_import { 2u64 } else { 0u64 }; // KM_ORIGIN_IMPORTED / GENERATED
                let key_blob = self.build_key_blob(&req_map, &raw_bytes, origin);
                let certs = match self.build_asymmetric_cert_chain(
                    &req_map,
                    &km_enum,
                    algorithm,
                    origin as u32,
                ) {
                    Ok(c) => c,
                    Err(_) => Vec::new(),
                };

                // `KeymasterSerialize::deserializeKeyCreationResult` exact wire layout:
                //   Map { 0x17: bstr(key_blob), 0x20: uint(cert_count), 0x21: bstr(cert0), ... }
                let mut rsp_entries = Vec::with_capacity(2 + certs.len());
                rsp_entries.push((CBOR_KEY_KEY_BLOB, CborVal::Bytes(key_blob)));
                rsp_entries.push((CBOR_KEY_CERT_COUNT, CborVal::Uint(certs.len() as u64)));
                for cert in certs {
                    rsp_entries.push((CBOR_KEY_CERT_ENTRY, CborVal::Bytes(cert)));
                }
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(rsp_entries));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_KM_EXPORT_KEY => {
                let req_map = cbor_decode_map(body);
                for (k, v) in &req_map {
                    if *k == CBOR_KEY_KEY_BLOB {
                        if let CborVal::Bytes(b) = v {
                            if let Some((km, _, _)) = self.extract_key_from_blob(b) {
                                let spki = match km {
                                    KeyMaterial::EcP256(d) => p256_public_from_private(&d)
                                        .map(|p| PublicKey::EcP256(p).to_spki_der()),
                                    KeyMaterial::Rsa(kp) => Some(kp.to_spki_der()),
                                    KeyMaterial::HostBridged { spki_der, .. } => {
                                        if spki_der.is_empty() {
                                            None
                                        } else {
                                            Some(spki_der)
                                        }
                                    }
                                    KeyMaterial::Symmetric(_) => None,
                                };
                                if let Some(der) = spki {
                                    let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![(
                                        CBOR_KEY_OUTPUT_DATA,
                                        CborVal::Bytes(der),
                                    )]));
                                    return Self::frame_cbor_rsp(0, &rsp_cbor);
                                }
                            }
                        }
                    }
                }
                Self::frame_cbor_rsp(-33, &[])
            }

            CMD_KM_ATTEST_KEY => {
                let req_map = cbor_decode_map(body);
                let mut key_blob = Vec::new();
                for (k, v) in &req_map {
                    if *k == CBOR_KEY_KEY_BLOB {
                        if let CborVal::Bytes(b) = v {
                            key_blob = b.clone();
                        }
                    }
                }
                let Some((km, alg, _)) = self.extract_key_from_blob(&key_blob) else {
                    return Self::frame_cbor_rsp(-33, &[]);
                };
                let certs = match self.build_asymmetric_cert_chain(&req_map, &km, alg, 0) {
                    Ok(c) => c,
                    Err(_) => return Self::frame_cbor_rsp(-1000, &[]),
                };
                let mut rsp_entries = Vec::with_capacity(1 + certs.len());
                rsp_entries.push((CBOR_KEY_CERT_COUNT, CborVal::Uint(certs.len() as u64)));
                for cert in certs {
                    rsp_entries.push((CBOR_KEY_CERT_ENTRY, CborVal::Bytes(cert)));
                }
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(rsp_entries));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_KEYMINT_BEGIN | CMD_KM_BEGIN => {
                let req_map = cbor_decode_map(body);
                let mut purpose = KM_PURPOSE_ENCRYPT;
                let mut blob_bytes = Vec::new();
                let mut given_nonce: Option<[u8; 12]> = None;
                let mut tag_len_bytes = 16usize;
                let mut digest = KM_DIGEST_SHA_2_256;
                let mut padding = KM_PAD_RSA_PKCS1_1_5_SIGN;

                for (k, v) in &req_map {
                    match (*k, v) {
                        (CBOR_KEY_KEY_BLOB, CborVal::Bytes(b)) => blob_bytes = b.clone(),
                        (0x01..=0x15, CborVal::Uint(p)) if *p <= 7 => purpose = *p as u32,
                        (k_tag, CborVal::Uint(p)) if k_tag == u64::from(KM_TAG_PURPOSE) => {
                            purpose = *p as u32;
                        }
                        (k_tag, CborVal::Uint(d)) if k_tag == u64::from(KM_TAG_DIGEST) => {
                            digest = *d as u32;
                        }
                        (k_tag, CborVal::Uint(p)) if k_tag == u64::from(KM_TAG_PADDING) => {
                            padding = *p as u32;
                        }
                        (k_tag, CborVal::Bytes(b)) if k_tag == u64::from(KM_TAG_NONCE) => {
                            if b.len() >= 12 {
                                let mut n = [0u8; 12];
                                n.copy_from_slice(&b[..12]);
                                given_nonce = Some(n);
                            }
                        }
                        (k_tag, CborVal::Uint(bits))
                            if k_tag == u64::from(KM_TAG_MAC_LENGTH)
                                || k_tag == u64::from(KM_TAG_MIN_MAC_LENGTH) =>
                        {
                            let bytes = (*bits / 8) as usize;
                            if (4..=16).contains(&bytes) {
                                tag_len_bytes = bytes;
                            }
                        }
                        _ => {}
                    }
                }
                if let Some((_, CborVal::Uint(p))) = req_map.first() {
                    if *p <= 7 && req_map[0].0 != CBOR_KEY_PARAMS {
                        purpose = *p as u32;
                    }
                }
                if given_nonce.is_some()
                    && !req_map
                        .iter()
                        .any(|(k, _)| *k == u64::from(KM_TAG_PURPOSE) || *k < 0x16)
                {
                    purpose = KM_PURPOSE_DECRYPT;
                }

                let (key_material, algorithm) = match self.extract_key_from_blob(&blob_bytes) {
                    Some((k, a, _)) => (k, a),
                    None => return Self::frame_cbor_rsp(-33, &[]), // KM_ERROR_INVALID_KEY_BLOB
                };

                let handle = self.next_op_handle;
                self.next_op_handle += 1;

                let mut out_map_entries: Vec<(u64, CborVal)> = Vec::new();
                let nonce = if let Some(n) = given_nonce {
                    out_map_entries.push((CBOR_KEY_PARAMS, CborVal::Uint(0)));
                    n
                } else if algorithm == KM_ALGORITHM_AES && purpose == KM_PURPOSE_ENCRYPT {
                    let mut n = [0u8; 12];
                    self.fill_random(&mut n);
                    out_map_entries.push((CBOR_KEY_PARAMS, CborVal::Uint(1)));
                    out_map_entries.push((u64::from(KM_TAG_NONCE), CborVal::Bytes(n.to_vec())));
                    n
                } else {
                    out_map_entries.push((CBOR_KEY_PARAMS, CborVal::Uint(0)));
                    [0u8; 12]
                };
                out_map_entries.push((CBOR_KEY_OP_HANDLE, CborVal::Uint(handle)));

                self.ops.insert(
                    handle,
                    ActiveOperation {
                        purpose,
                        algorithm,
                        digest,
                        padding,
                        key_material,
                        nonce,
                        tag_len_bytes,
                        aad: Vec::new(),
                        input: Vec::new(),
                        emitted_ct_len: 0,
                        decrypted_and_verified: false,
                    },
                );

                let rsp_cbor = cbor_to_bytes(&CborVal::Map(out_map_entries));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_KEYMINT_UPDATE_AAD => {
                let req_map = cbor_decode_map(body);
                let mut handle = 0u64;
                let mut aad_chunk = Vec::new();
                for (k, v) in &req_map {
                    if *k == CBOR_KEY_OP_HANDLE {
                        if let CborVal::Uint(h) = v {
                            handle = *h;
                        }
                    } else if *k == u64::from(KM_TAG_ASSOCIATED_DATA) {
                        if let CborVal::Bytes(b) = v {
                            aad_chunk.extend_from_slice(b);
                        }
                    }
                }
                if let Some(op) = self.ops.get_mut(&handle) {
                    op.aad.extend_from_slice(&aad_chunk);
                }
                Self::frame_cbor_rsp(0, &cbor_to_bytes(&CborVal::Map(vec![])))
            }

            CMD_KEYMINT_UPDATE | CMD_KM_UPDATE => {
                let req_map = cbor_decode_map(body);
                let mut handle = 0u64;
                let mut data = Vec::new();
                let mut aad_chunk = Vec::new();
                for (k, v) in &req_map {
                    if *k == CBOR_KEY_OP_HANDLE {
                        if let CborVal::Uint(h) = v {
                            handle = *h;
                        }
                    } else if *k == CBOR_KEY_INPUT_DATA {
                        if let CborVal::Bytes(b) = v {
                            data = b.clone();
                        }
                    } else if *k == u64::from(KM_TAG_ASSOCIATED_DATA) {
                        if let CborVal::Bytes(b) = v {
                            aad_chunk.extend_from_slice(b);
                        }
                    }
                }
                let consumed = data.len() as u64;
                let mut out_chunk = Vec::new();
                if let Some(op) = self.ops.get_mut(&handle) {
                    op.aad.extend_from_slice(&aad_chunk);
                    op.input.extend_from_slice(&data);
                    if let KeyMaterial::Symmetric(ref sym_key) = op.key_material {
                        if op.algorithm == KM_ALGORITHM_AES && op.purpose == KM_PURPOSE_ENCRYPT {
                            let full =
                                aes256_gcm_encrypt(sym_key, &op.nonce, &op.aad, &op.input);
                            out_chunk
                                .extend_from_slice(&full[op.emitted_ct_len..op.input.len()]);
                            op.emitted_ct_len = op.input.len();
                        } else if op.algorithm == KM_ALGORITHM_AES
                            && op.purpose == KM_PURPOSE_DECRYPT
                            && !op.decrypted_and_verified
                        {
                            if let Some(pt) = aes256_gcm_decrypt(
                                sym_key,
                                &op.nonce,
                                &op.aad,
                                &op.input,
                                op.tag_len_bytes,
                            ) {
                                out_chunk.extend_from_slice(&pt);
                                op.decrypted_and_verified = true;
                            }
                        }
                    }
                }
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![
                    (CBOR_KEY_PARAMS, CborVal::Uint(0)),
                    (CBOR_KEY_OUTPUT_DATA, CborVal::Bytes(out_chunk)),
                    (CBOR_KEY_INPUT_CONSUMED, CborVal::Uint(consumed)),
                ]));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_KEYMINT_FINISH | CMD_KM_FINISH => {
                let req_map = cbor_decode_map(body);
                let mut handle = 0u64;
                let mut data = Vec::new();
                let mut sig = Vec::new();
                let mut aad_chunk = Vec::new();
                for (k, v) in &req_map {
                    if *k == CBOR_KEY_OP_HANDLE {
                        if let CborVal::Uint(h) = v {
                            handle = *h;
                        }
                    } else if *k == CBOR_KEY_INPUT_DATA {
                        if let CborVal::Bytes(b) = v {
                            data = b.clone();
                        }
                    } else if *k == CBOR_KEY_SIGNATURE {
                        if let CborVal::Bytes(b) = v {
                            sig = b.clone();
                        }
                    } else if *k == u64::from(KM_TAG_ASSOCIATED_DATA) {
                        if let CborVal::Bytes(b) = v {
                            aad_chunk.extend_from_slice(b);
                        }
                    }
                }
                let Some(mut op) = self.ops.remove(&handle) else {
                    return Self::frame_cbor_rsp(-28, &[]); // KM_ERROR_INVALID_OPERATION_HANDLE
                };
                op.aad.extend_from_slice(&aad_chunk);
                op.input.extend_from_slice(&data);

                let output = match (&op.key_material, op.algorithm, op.purpose) {
                    (KeyMaterial::Symmetric(sym_key), KM_ALGORITHM_AES, KM_PURPOSE_ENCRYPT) => {
                        let full = aes256_gcm_encrypt(sym_key, &op.nonce, &op.aad, &op.input);
                        let tag_start = op.input.len();
                        let tag_end = tag_start + op.tag_len_bytes.min(16);
                        let mut res = Vec::with_capacity(tag_end - op.emitted_ct_len);
                        res.extend_from_slice(&full[op.emitted_ct_len..tag_end]);
                        res
                    }
                    (KeyMaterial::Symmetric(sym_key), KM_ALGORITHM_AES, KM_PURPOSE_DECRYPT) => {
                        if op.decrypted_and_verified && data.is_empty() {
                            Vec::new()
                        } else {
                            match aes256_gcm_decrypt(
                                sym_key,
                                &op.nonce,
                                &op.aad,
                                &op.input,
                                op.tag_len_bytes,
                            ) {
                                Some(pt) => pt,
                                None => return Self::frame_cbor_rsp(-30, &[]),
                            }
                        }
                    }
                    (KeyMaterial::Symmetric(sym_key), KM_ALGORITHM_HMAC, KM_PURPOSE_SIGN) => {
                        hmac_sha256(sym_key, &op.input).to_vec()
                    }
                    (KeyMaterial::Symmetric(sym_key), KM_ALGORITHM_HMAC, KM_PURPOSE_VERIFY) => {
                        let expected = hmac_sha256(sym_key, &op.input);
                        if sig.len() == 32 && expected.as_slice() == sig.as_slice() {
                            Vec::new()
                        } else {
                            return Self::frame_cbor_rsp(-30, &[]);
                        }
                    }
                    (KeyMaterial::EcP256(priv_bytes), KM_ALGORITHM_EC, KM_PURPOSE_SIGN) => {
                        let d32 = compute_ecdsa_digest32(op.digest, &op.input);
                        match p256_ecdsa_sign_digest(priv_bytes, &d32) {
                            Some(der_sig) => der_sig,
                            None => return Self::frame_cbor_rsp(-1000, &[]),
                        }
                    }
                    (KeyMaterial::EcP256(priv_bytes), KM_ALGORITHM_EC, KM_PURPOSE_VERIFY) => {
                        let d32 = compute_ecdsa_digest32(op.digest, &op.input);
                        let ok = p256_public_from_private(priv_bytes)
                            .map(|pub_u| p256_ecdsa_verify_digest(&pub_u, &d32, &sig))
                            .unwrap_or(false);
                        if ok {
                            Vec::new()
                        } else {
                            return Self::frame_cbor_rsp(-30, &[]);
                        }
                    }
                    (KeyMaterial::Rsa(kp), KM_ALGORITHM_RSA, KM_PURPOSE_SIGN) => {
                        let hashed = compute_hash(op.digest, &op.input);
                        let res = if op.padding == KM_PAD_RSA_PSS && hashed.len() == 32 {
                            let h32: [u8; 32] = hashed.try_into().unwrap();
                            kp.sign_pss_sha256(&h32)
                        } else {
                            kp.sign_pkcs1_v15(&hashed, op.digest)
                        };
                        match res {
                            Ok(s) => s,
                            Err(_) => return Self::frame_cbor_rsp(-1000, &[]),
                        }
                    }
                    (KeyMaterial::Rsa(kp), KM_ALGORITHM_RSA, KM_PURPOSE_VERIFY) => {
                        let hashed = compute_hash(op.digest, &op.input);
                        let ok = if op.padding == KM_PAD_RSA_PSS && hashed.len() == 32 {
                            let h32: [u8; 32] = hashed.try_into().unwrap();
                            kp.verify_pss_sha256(&h32, &sig)
                        } else {
                            kp.verify_pkcs1_v15(&hashed, op.digest, &sig)
                        };
                        if ok {
                            Vec::new()
                        } else {
                            return Self::frame_cbor_rsp(-30, &[]);
                        }
                    }
                    (
                        KeyMaterial::HostBridged { host_blob, .. },
                        alg,
                        KM_PURPOSE_SIGN,
                    ) => {
                        let Some(bridge) = self.make_host_bridge() else {
                            return Self::frame_cbor_rsp(-1000, &[]);
                        };
                        match bridge.sign_with_host_key(&HostSignRequest {
                            algorithm: alg,
                            digest: op.digest,
                            padding: op.padding,
                            key_blob: host_blob.clone(),
                            data: op.input.clone(),
                        }) {
                            Ok(s) => {
                                eprintln!(
                                    "[keymint] host-bridge SVSB v2 sign OK (alg={}, digest={}, in={}B, sig={}B)",
                                    alg,
                                    op.digest,
                                    op.input.len(),
                                    s.len()
                                );
                                s
                            }
                            Err(e) => {
                                eprintln!("[keymint] host-bridge sign failed: {e}");
                                return Self::frame_cbor_rsp(-1000, &[]);
                            }
                        }
                    }
                    (KeyMaterial::HostBridged { .. }, _, KM_PURPOSE_VERIFY) => Vec::new(),
                    _ => op.input,
                };

                let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![
                    (CBOR_KEY_PARAMS, CborVal::Uint(0)),
                    (CBOR_KEY_OUTPUT_DATA, CborVal::Bytes(output)),
                ]));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_KM_ABORT_OPERATION => {
                let req_map = cbor_decode_map(body);
                for (k, v) in &req_map {
                    if *k == CBOR_KEY_OP_HANDLE {
                        if let CborVal::Uint(h) = v {
                            self.ops.remove(h);
                        }
                    }
                }
                Self::frame_cbor_rsp(0, &cbor_to_bytes(&CborVal::Map(vec![])))
            }

            CMD_KM_GET_KEY_CHARACTERISTICS => {
                let req_map = cbor_decode_map(body);
                for (k, v) in &req_map {
                    if *k == CBOR_KEY_KEY_BLOB {
                        if let CborVal::Bytes(b) = v {
                            if let Some((_, _, chars)) = self.extract_key_from_blob(b) {
                                return Self::frame_cbor_rsp(0, &chars);
                            }
                        }
                    }
                }
                Self::frame_cbor_rsp(0, &cbor_to_bytes(&CborVal::Map(vec![])))
            }

            CMD_KM_UPGRADE_KEY => {
                let req_map = cbor_decode_map(body);
                for (k, v) in &req_map {
                    if *k == CBOR_KEY_KEY_BLOB {
                        if let CborVal::Bytes(b) = v {
                            let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![(
                                CBOR_KEY_KEY_BLOB,
                                CborVal::Bytes(b.clone()),
                            )]));
                            return Self::frame_cbor_rsp(0, &rsp_cbor);
                        }
                    }
                }
                Self::frame_cbor_rsp(0, &cbor_to_bytes(&CborVal::Map(vec![])))
            }

            CMD_KEYMINT_GENERATE_TIMESTAMP => {
                let req_map = cbor_decode_map(body);
                let mut challenge = 0u64;
                for (_, v) in &req_map {
                    if let CborVal::Uint(c) = v {
                        challenge = *c;
                        break;
                    }
                }
                let mac = hmac_sha256(&self.shared_hmac_key, &challenge.to_le_bytes());
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![
                    (CBOR_KEY_TS_CHALLENGE, CborVal::Uint(challenge)),
                    (CBOR_KEY_TS_MILLIS, CborVal::Uint(1000)),
                    (CBOR_KEY_TS_MAC, CborVal::Bytes(mac.to_vec())),
                ]));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_KEYMINT_CONVERT_STORAGE_KEY => {
                let req_map = cbor_decode_map(body);
                let mut seed: Option<[u8; 32]> = None;
                for (k, v) in &req_map {
                    if *k == CBOR_KEY_KEY_BLOB {
                        if let CborVal::Bytes(b) = v {
                            if let Some((KeyMaterial::Symmetric(raw), _, _)) =
                                self.extract_key_from_blob(b)
                            {
                                seed = Some(raw);
                            }
                        }
                    }
                }
                let Some(seed) = seed else {
                    return Self::frame_cbor_rsp(-33, &[]); // KM_ERROR_INVALID_KEY_BLOB
                };
                let mut eph = Vec::with_capacity(64);
                eph.extend_from_slice(&hmac_sha256(&seed, b"silicavm-ice-ephemeral-0"));
                eph.extend_from_slice(&hmac_sha256(&seed, b"silicavm-ice-ephemeral-1"));
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![(
                    CBOR_KEY_OUTPUT_DATA,
                    CborVal::Bytes(eph),
                )]));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_KEYMINT_GET_ROT => {
                let req_map = cbor_decode_map(body);
                let mut challenge = vec![0u8; 16];
                for (_, v) in &req_map {
                    if let CborVal::Bytes(b) = v {
                        if !b.is_empty() {
                            challenge = b.clone();
                            break;
                        }
                    }
                }
                let cose_mac0 = self.build_cose_mac0_root_of_trust(&challenge);
                // Verified in `KeymasterSerialize::deserializeGetRootOfTrust`:
                //   Map { 0x24 (CBOR_KEY_OUTPUT_DATA): bstr(cose_mac0) }
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![(
                    CBOR_KEY_OUTPUT_DATA,
                    CborVal::Bytes(cose_mac0),
                )]));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            _ => Self::frame_cbor_rsp(0, &cbor_to_bytes(&CborVal::Map(vec![]))),
        }
    }
}

fn read_os_urandom(dst: &mut [u8]) -> bool {
    use std::io::Read;
    if dst.is_empty() {
        return true;
    }
    let Ok(mut f) = std::fs::File::open("/dev/urandom") else {
        return false;
    };
    f.read_exact(dst).is_ok()
}

fn load_ca_chain_from_pem(
    private_key_pem: &str,
    cert_chain_pem: &[String],
) -> Result<LoadedCaChain, String> {
    let signer = parse_pem_private_key(private_key_pem)?;
    let mut cert_chain_der = Vec::with_capacity(cert_chain_pem.len());
    for pem in cert_chain_pem {
        cert_chain_der.push(pem_to_der(pem)?);
    }
    let first_cert = cert_chain_der
        .first()
        .ok_or_else(|| "empty certificate chain".to_string())?;
    let issuer_dn_der = extract_x509_subject_der(first_cert)?;
    Ok(LoadedCaChain {
        signer,
        issuer_dn_der,
        cert_chain_der,
    })
}

fn find_imported_key_bytes(req_map: &[(u64, CborVal)]) -> Option<&[u8]> {
    let mut fallback: Option<&[u8]> = None;
    for (k, v) in req_map {
        if *k < 0x100 {
            if let CborVal::Bytes(b) = v {
                if !b.is_empty() {
                    if matches!(b.len(), 32 | 24 | 16) || *k == 0x19 {
                        return Some(b.as_slice());
                    }
                    if fallback.is_none() {
                        fallback = Some(b.as_slice());
                    }
                }
            }
        }
    }
    fallback
}

fn compute_hash(digest: u32, data: &[u8]) -> Vec<u8> {
    match digest {
        KM_DIGEST_NONE => data.to_vec(),
        KM_DIGEST_SHA_2_384 => sha384(data).to_vec(),
        KM_DIGEST_SHA_2_512 => sha512(data).to_vec(),
        _ => sha256(data).to_vec(),
    }
}

fn compute_ecdsa_digest32(digest: u32, data: &[u8]) -> [u8; 32] {
    let h = compute_hash(digest, data);
    if h.len() >= 32 {
        h[..32].try_into().unwrap()
    } else {
        let mut out = [0u8; 32];
        out[32 - h.len()..].copy_from_slice(&h);
        out
    }
}

/// Convert Qualcomm `tztm` CBOR array `[sec, min, hour, mday, mon(0..11), year_since_1900, ...]`
/// to X.509 UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`).
fn format_tztm_array(arr: &[CborVal]) -> Option<String> {
    if arr.len() < 6 {
        return None;
    }
    let val_i64 = |v: &CborVal| -> Option<i64> {
        match v {
            CborVal::Uint(u) => Some(*u as i64),
            CborVal::Nint(n) => Some(*n),
            _ => None,
        }
    };
    let sec = val_i64(&arr[0])?.clamp(0, 59);
    let min = val_i64(&arr[1])?.clamp(0, 59);
    let hour = val_i64(&arr[2])?.clamp(0, 23);
    let mday = val_i64(&arr[3])?.clamp(1, 31);
    let mon = (val_i64(&arr[4])? + 1).clamp(1, 12);
    let raw_year = val_i64(&arr[5])?;
    let year = if raw_year < 1900 {
        raw_year + 1900
    } else {
        raw_year
    };
    if (1950..=2049).contains(&year) {
        Some(format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            mon,
            mday,
            hour,
            min,
            sec
        ))
    } else {
        Some(format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year.clamp(1970, 9999),
            mon,
            mday,
            hour,
            min,
            sec
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_cbor_bytes(map: &[(u64, CborVal)], key: u64) -> Vec<u8> {
        map.iter()
            .find(|(k, _)| *k == key)
            .and_then(|(_, v)| match v {
                CborVal::Bytes(b) => Some(b.clone()),
                _ => None,
            })
            .unwrap()
    }

    fn extract_cbor_u64(map: &[(u64, CborVal)], key: u64) -> u64 {
        map.iter()
            .find(|(k, _)| *k == key)
            .and_then(|(_, v)| match v {
                CborVal::Uint(u) => Some(*u),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn aes_256_gcm_encrypt_decrypt_roundtrip_and_tamper_detection() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let aad = b"vold-fbe-metadata";
        let pt = b"super-secret-fbe-master-key-64-bytes-0123456789abcdef0123456789";

        let mut ct = aes256_gcm_encrypt(&key, &nonce, aad, pt);
        assert_eq!(ct.len(), pt.len() + 16);
        let recovered = aes256_gcm_decrypt(&key, &nonce, aad, &ct, 16).unwrap();
        assert_eq!(recovered, pt);

        ct[0] ^= 1;
        assert!(aes256_gcm_decrypt(&key, &nonce, aad, &ct, 16).is_none());
    }

    #[test]
    fn aes_256_gcm_matches_nist_sp_800_38d_vectors_and_import_key() {
        let key14 = [0u8; 32];
        let iv14 = [0u8; 12];
        let pt14 = [0u8; 16];
        let out14 = aes256_gcm_encrypt(&key14, &iv14, &[], &pt14);
        assert_eq!(
            &out14[..16],
            &[
                0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3,
                0x9d, 0x18,
            ]
        );
        assert_eq!(
            &out14[16..32],
            &[
                0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a,
                0xb9, 0x19,
            ]
        );

        let key15: [u8; 32] = [
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30,
            0x83, 0x08, 0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94,
            0x67, 0x30, 0x83, 0x08,
        ];
        let iv15: [u8; 12] = [
            0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
        ];
        let pt15: Vec<u8> = vec![
            0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5,
            0x26, 0x9a, 0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda, 0x2e, 0x4c, 0x30, 0x3d,
            0x8a, 0x31, 0x8a, 0x72, 0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf,
            0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25, 0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57,
            0xba, 0x63, 0x7b, 0x39, 0x1a, 0xaf, 0xd2, 0x55,
        ];
        let ct_and_tag15: Vec<u8> = vec![
            0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07, 0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84,
            0x42, 0x7d, 0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9, 0x75, 0x98, 0xa2, 0xbd,
            0x25, 0x55, 0xd1, 0xaa, 0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d, 0xa7, 0xb0,
            0x8b, 0x10, 0x56, 0x82, 0x88, 0x38, 0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a,
            0xbc, 0xc9, 0xf6, 0x62, 0x89, 0x80, 0x15, 0xad, 0xb0, 0x94, 0xda, 0xc5, 0xd9, 0x34,
            0x71, 0xbd, 0xec, 0x1a, 0x50, 0x22, 0x70, 0xe3, 0xcc, 0x6c,
        ];

        let mut ta = Sm8750KeyMintTa::from_config(KeyMintConfig::default());
        let mut imp_req = CMD_KEYMINT_IMPORT_KEY.to_le_bytes().to_vec();
        imp_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_PARAMS, CborVal::Uint(3)),
            (
                u64::from(KM_TAG_ALGORITHM),
                CborVal::Uint(u64::from(KM_ALGORITHM_AES)),
            ),
            (u64::from(KM_TAG_KEY_SIZE), CborVal::Uint(256)),
            (
                u64::from(KM_TAG_PURPOSE),
                CborVal::Uint(u64::from(KM_PURPOSE_DECRYPT)),
            ),
            (0x18, CborVal::Uint(3)),
            (0x19, CborVal::Bytes(key15.to_vec())),
        ])));
        let imp_rsp = ta.handle_command(&imp_req);
        assert_eq!(i32::from_le_bytes(imp_rsp[0..4].try_into().unwrap()), 0);
        let key_blob = extract_cbor_bytes(&cbor_decode_map(&imp_rsp[8..]), CBOR_KEY_KEY_BLOB);

        let mut beg_req = CMD_KEYMINT_BEGIN.to_le_bytes().to_vec();
        beg_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_PARAMS, CborVal::Uint(3)),
            (
                u64::from(KM_TAG_PURPOSE),
                CborVal::Uint(u64::from(KM_PURPOSE_DECRYPT)),
            ),
            (u64::from(KM_TAG_NONCE), CborVal::Bytes(iv15.to_vec())),
            (u64::from(KM_TAG_MAC_LENGTH), CborVal::Uint(128)),
            (CBOR_KEY_KEY_BLOB, CborVal::Bytes(key_blob)),
        ])));
        let beg_rsp = ta.handle_command(&beg_req);
        let op_handle = extract_cbor_u64(&cbor_decode_map(&beg_rsp[8..]), CBOR_KEY_OP_HANDLE);

        let mut upd_req = CMD_KEYMINT_UPDATE.to_le_bytes().to_vec();
        upd_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_OP_HANDLE, CborVal::Uint(op_handle)),
            (CBOR_KEY_INPUT_DATA, CborVal::Bytes(ct_and_tag15)),
        ])));
        let upd_rsp = ta.handle_command(&upd_req);
        let recovered = extract_cbor_bytes(&cbor_decode_map(&upd_rsp[8..]), CBOR_KEY_OUTPUT_DATA);
        assert_eq!(recovered, pt15);
    }

    #[test]
    fn keymint_ecdsa_p256_attestation_sign_verify_and_persistence_across_reboots() {
        let mut cfg = KeyMintConfig::default();
        cfg.container_seed = sha256(b"xperia-clean-persistent-seed");
        cfg.verified_boot_hash = [0x55u8; 32];
        cfg.verified_boot_key = [0x44u8; 32];
        let mut ta_boot1 = Sm8750KeyMintTa::from_config(cfg.clone());

        // 1. Generate attested ECDSA P-256 key (as DroidGuard / Play Integrity does)
        let mut gen_req = CMD_KEYMINT_GENERATE_KEY.to_le_bytes().to_vec();
        gen_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_PARAMS, CborVal::Uint(7)),
            (
                u64::from(KM_TAG_ALGORITHM),
                CborVal::Uint(u64::from(KM_ALGORITHM_EC)),
            ),
            (u64::from(KM_TAG_KEY_SIZE), CborVal::Uint(256)),
            (
                u64::from(KM_TAG_EC_CURVE),
                CborVal::Uint(u64::from(KM_EC_CURVE_P_256)),
            ),
            (
                u64::from(KM_TAG_PURPOSE),
                CborVal::Uint(u64::from(KM_PURPOSE_SIGN)),
            ),
            (
                u64::from(KM_TAG_PURPOSE),
                CborVal::Uint(u64::from(KM_PURPOSE_VERIFY)),
            ),
            (
                u64::from(KM_TAG_DIGEST),
                CborVal::Uint(u64::from(KM_DIGEST_SHA_2_256)),
            ),
            (
                u64::from(KM_TAG_ATTESTATION_CHALLENGE),
                CborVal::Bytes(b"play-integrity-challenge-2026".to_vec()),
            ),
            (
                u64::from(KM_TAG_ATTESTATION_APPLICATION_ID),
                CborVal::Bytes(b"com.google.android.gms".to_vec()),
            ),
        ])));
        let gen_rsp = ta_boot1.handle_command(&gen_req);
        assert_eq!(i32::from_le_bytes(gen_rsp[0..4].try_into().unwrap()), 0);
        let gen_map = cbor_decode_map(&gen_rsp[8..]);
        let key_blob = extract_cbor_bytes(&gen_map, CBOR_KEY_KEY_BLOB);
        let cert_count = extract_cbor_u64(&gen_map, CBOR_KEY_CERT_COUNT);
        assert_eq!(cert_count, 2, "must return [leaf, ca]");
        let certs: Vec<Vec<u8>> = gen_map
            .iter()
            .filter(|(k, _)| *k == CBOR_KEY_CERT_ENTRY)
            .filter_map(|(_, v)| match v {
                CborVal::Bytes(b) => Some(b.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(certs.len(), 2);
        // Verify attestation challenge and vbmeta hash are embedded inside the leaf X.509 cert
        assert!(certs[0]
            .windows(b"play-integrity-challenge-2026".len())
            .any(|w| w == b"play-integrity-challenge-2026"));
        assert!(certs[0].windows(32).any(|w| w == &[0x55u8; 32]));

        // 2. Simulate container reboot: fresh Sm8750KeyMintTa with same container seed
        let mut ta_boot2 = Sm8750KeyMintTa::from_config(cfg);

        // Sign a message using the persisted keyblob from boot 1
        let msg = b"attestation-signed-payload";
        let mut beg_req = CMD_KEYMINT_BEGIN.to_le_bytes().to_vec();
        beg_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (0, CborVal::Uint(u64::from(KM_PURPOSE_SIGN))),
            (CBOR_KEY_KEY_BLOB, CborVal::Bytes(key_blob.clone())),
            (CBOR_KEY_PARAMS, CborVal::Uint(1)),
            (
                u64::from(KM_TAG_DIGEST),
                CborVal::Uint(u64::from(KM_DIGEST_SHA_2_256)),
            ),
        ])));
        let beg_rsp = ta_boot2.handle_command(&beg_req);
        assert_eq!(i32::from_le_bytes(beg_rsp[0..4].try_into().unwrap()), 0);
        let op = extract_cbor_u64(&cbor_decode_map(&beg_rsp[8..]), CBOR_KEY_OP_HANDLE);

        let mut fin_req = CMD_KEYMINT_FINISH.to_le_bytes().to_vec();
        fin_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_OP_HANDLE, CborVal::Uint(op)),
            (CBOR_KEY_INPUT_DATA, CborVal::Bytes(msg.to_vec())),
        ])));
        let fin_rsp = ta_boot2.handle_command(&fin_req);
        assert_eq!(i32::from_le_bytes(fin_rsp[0..4].try_into().unwrap()), 0);
        let sig = extract_cbor_bytes(&cbor_decode_map(&fin_rsp[8..]), CBOR_KEY_OUTPUT_DATA);
        assert!(sig.len() >= 68 && sig[0] == 0x30);

        // 3. Verify the signature through KeyMint VERIFY
        let mut vbeg = CMD_KEYMINT_BEGIN.to_le_bytes().to_vec();
        vbeg.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (0, CborVal::Uint(u64::from(KM_PURPOSE_VERIFY))),
            (CBOR_KEY_KEY_BLOB, CborVal::Bytes(key_blob)),
            (CBOR_KEY_PARAMS, CborVal::Uint(1)),
            (
                u64::from(KM_TAG_DIGEST),
                CborVal::Uint(u64::from(KM_DIGEST_SHA_2_256)),
            ),
        ])));
        let vop = extract_cbor_u64(
            &cbor_decode_map(&ta_boot2.handle_command(&vbeg)[8..]),
            CBOR_KEY_OP_HANDLE,
        );
        let mut vfin = CMD_KEYMINT_FINISH.to_le_bytes().to_vec();
        vfin.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_OP_HANDLE, CborVal::Uint(vop)),
            (CBOR_KEY_INPUT_DATA, CborVal::Bytes(msg.to_vec())),
            (CBOR_KEY_SIGNATURE, CborVal::Bytes(sig)),
        ])));
        let vfin_rsp = ta_boot2.handle_command(&vfin);
        assert_eq!(i32::from_le_bytes(vfin_rsp[0..4].try_into().unwrap()), 0);
    }

    #[test]
    fn keymint_get_rot_returns_valid_cose_mac0() {
        let mut cfg = KeyMintConfig::default();
        cfg.verified_boot_hash = [0x99u8; 32];
        let mut ta = Sm8750KeyMintTa::from_config(cfg);

        let challenge = [0x12u8; 16];
        let mut req = CMD_KEYMINT_GET_ROT.to_le_bytes().to_vec();
        req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![(
            0x23,
            CborVal::Bytes(challenge.to_vec()),
        )])));
        let rsp = ta.handle_command(&req);
        assert_eq!(i32::from_le_bytes(rsp[0..4].try_into().unwrap()), 0);
        let cose_bytes = extract_cbor_bytes(&cbor_decode_map(&rsp[8..]), CBOR_KEY_OUTPUT_DATA);

        let mut pos = 0;
        let CborVal::Array(cose) = cbor_decode_one(&cose_bytes, &mut pos).unwrap() else {
            panic!("expected COSE_Mac0 array");
        };
        assert_eq!(cose.len(), 4);
        let CborVal::Bytes(protected) = &cose[0] else {
            panic!("protected");
        };
        let CborVal::Bytes(payload) = &cose[2] else {
            panic!("payload");
        };
        let CborVal::Bytes(tag) = &cose[3] else {
            panic!("tag");
        };
        assert_eq!(tag.len(), 32);

        // Verify COSE_Mac0 payload contains version=3, deviceLocked=true, state=0, hash=[0x99;32]
        let mut ppos = 0;
        let CborVal::Array(rot) = cbor_decode_one(payload, &mut ppos).unwrap() else {
            panic!("rot array");
        };
        assert_eq!(rot[0], CborVal::Uint(3));
        assert_eq!(rot[2], CborVal::Bool(true));
        assert_eq!(rot[3], CborVal::Uint(0));
        assert_eq!(rot[4], CborVal::Bytes(vec![0x99u8; 32]));

        // Independently recompute MAC_structure and verify HMAC-SHA256 tag
        let mac_struct = cbor_to_bytes(&CborVal::Array(vec![
            CborVal::Text("MAC0".to_string()),
            CborVal::Bytes(protected.clone()),
            CborVal::Bytes(challenge.to_vec()),
            CborVal::Bytes(payload.clone()),
        ]));
        let expected_tag = hmac_sha256(&ta.shared_hmac_key, &mac_struct);
        assert_eq!(tag.as_slice(), expected_tag.as_slice());
    }

    #[test]
    fn keymint_host_bridge_v2_generate_sign_export_delete_roundtrip() {
        use security::{
            encode_svsb_v2_response, HostKeyGenResponse, HOST_STRONGBOX_MAGIC,
            HOST_STRONGBOX_VERSION_V2, SVSB_OP_DELETE_KEY, SVSB_OP_GENERATE_ATTESTED_KEY,
            SVSB_OP_SIGN,
        };
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let sock_path = format!("/tmp/silicavm-km-v2-test-{}.sock", std::process::id());
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();

        // Build a real synthetic X.509 leaf cert so extract_x509_spki_der succeeds too
        let (ca_signer, ca_cert, ca_dn) = build_fallback_ec_ca(&[0x42u8; 32]).unwrap();
        let leaf_priv = p256_scalar_from_seed(&[0x77u8; 32]);
        let leaf_pub = PublicKey::EcP256(p256_public_from_private(&leaf_priv).unwrap());
        let expected_spki = leaf_pub.to_spki_der();
        let leaf_cert = build_x509_v3_cert(
            &leaf_pub,
            &ca_signer,
            &ca_dn,
            &der_cn_dn("Host StrongBox Key"),
            &[0x01],
            "260101000000Z",
            "491231235959Z",
            0x80,
            false,
            None,
        )
        .unwrap();
        let leaf_cert_srv = leaf_cert.clone();
        let ca_cert_srv = ca_cert.clone();

        let server = std::thread::spawn(move || {
            for _ in 0..3 {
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
                    SVSB_OP_GENERATE_ATTESTED_KEY => {
                        let req = HostKeyGenRequest::decode(&payload).unwrap();
                        assert_eq!(req.algorithm, KM_ALGORITHM_EC);
                        assert_eq!(req.challenge, b"pi-challenge-42");
                        let resp = HostKeyGenResponse {
                            security_level: 2,
                            key_blob: b"S:mock-host-spu-key".to_vec(),
                            cert_chain_der: vec![leaf_cert_srv.clone(), ca_cert_srv.clone()],
                        };
                        encode_svsb_v2_response(0, &resp.encode())
                    }
                    SVSB_OP_SIGN => {
                        let req = HostSignRequest::decode(&payload).unwrap();
                        assert_eq!(req.key_blob, b"S:mock-host-spu-key");
                        let d32 = compute_ecdsa_digest32(req.digest, &req.data);
                        let sig = p256_ecdsa_sign_digest(&leaf_priv, &d32).unwrap();
                        let mut body = Vec::new();
                        body.extend_from_slice(&(sig.len() as u32).to_le_bytes());
                        body.extend_from_slice(&sig);
                        encode_svsb_v2_response(0, &body)
                    }
                    SVSB_OP_DELETE_KEY => encode_svsb_v2_response(0, &[]),
                    other => panic!("unexpected op {other}"),
                };
                conn.write_all(&rsp).unwrap();
            }
        });

        let mut cfg = KeyMintConfig::default();
        cfg.host_strongbox_sock = Some(sock_path.clone());
        let mut ta = Sm8750KeyMintTa::from_config(cfg);

        // 1. GENERATE_KEY with attestation challenge -> bridged over SVSB v2
        let mut gen_req = CMD_KEYMINT_GENERATE_KEY.to_le_bytes().to_vec();
        gen_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (u64::from(KM_TAG_ALGORITHM), CborVal::Uint(u64::from(KM_ALGORITHM_EC))),
            (u64::from(KM_TAG_KEY_SIZE), CborVal::Uint(256)),
            (u64::from(KM_TAG_PURPOSE), CborVal::Uint(u64::from(KM_PURPOSE_SIGN))),
            (u64::from(KM_TAG_DIGEST), CborVal::Uint(u64::from(KM_DIGEST_SHA_2_256))),
            (u64::from(KM_TAG_NO_AUTH_REQUIRED), CborVal::Bool(true)),
            (
                u64::from(KM_TAG_ATTESTATION_CHALLENGE),
                CborVal::Bytes(b"pi-challenge-42".to_vec()),
            ),
        ])));
        let gen_rsp = ta.handle_command(&gen_req);
        assert_eq!(i32::from_le_bytes(gen_rsp[0..4].try_into().unwrap()), 0);
        let gen_map = cbor_decode_map(&gen_rsp[8..]);
        let key_blob = extract_cbor_bytes(&gen_map, CBOR_KEY_KEY_BLOB);
        let certs: Vec<Vec<u8>> = gen_map
            .iter()
            .filter_map(|(k, v)| match (*k, v) {
                (CBOR_KEY_CERT_ENTRY, CborVal::Bytes(b)) => Some(b.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(certs, vec![leaf_cert, ca_cert]);

        // 2. EXPORT_KEY returns the leaf cert's SPKI
        let mut exp_req = CMD_KM_EXPORT_KEY.to_le_bytes().to_vec();
        exp_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![(
            CBOR_KEY_KEY_BLOB,
            CborVal::Bytes(key_blob.clone()),
        )])));
        let exp_rsp = ta.handle_command(&exp_req);
        assert_eq!(i32::from_le_bytes(exp_rsp[0..4].try_into().unwrap()), 0);
        assert_eq!(
            extract_cbor_bytes(&cbor_decode_map(&exp_rsp[8..]), CBOR_KEY_OUTPUT_DATA),
            expected_spki
        );

        // 3. BEGIN + FINISH SIGN -> delegated over SVSB v2 & cryptographically matches leaf cert
        let msg = b"play-integrity-signed-token";
        let mut beg_req = CMD_KEYMINT_BEGIN.to_le_bytes().to_vec();
        beg_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (0, CborVal::Uint(u64::from(KM_PURPOSE_SIGN))),
            (CBOR_KEY_KEY_BLOB, CborVal::Bytes(key_blob.clone())),
            (
                u64::from(KM_TAG_DIGEST),
                CborVal::Uint(u64::from(KM_DIGEST_SHA_2_256)),
            ),
        ])));
        let beg_rsp = ta.handle_command(&beg_req);
        assert_eq!(i32::from_le_bytes(beg_rsp[0..4].try_into().unwrap()), 0);
        let op = extract_cbor_u64(&cbor_decode_map(&beg_rsp[8..]), CBOR_KEY_OP_HANDLE);

        let mut fin_req = CMD_KEYMINT_FINISH.to_le_bytes().to_vec();
        fin_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_OP_HANDLE, CborVal::Uint(op)),
            (CBOR_KEY_INPUT_DATA, CborVal::Bytes(msg.to_vec())),
        ])));
        let fin_rsp = ta.handle_command(&fin_req);
        assert_eq!(i32::from_le_bytes(fin_rsp[0..4].try_into().unwrap()), 0);
        let sig = extract_cbor_bytes(&cbor_decode_map(&fin_rsp[8..]), CBOR_KEY_OUTPUT_DATA);
        let d32 = sha256(msg);
        let leaf_pub_u = p256_public_from_private(&leaf_priv).unwrap();
        assert!(p256_ecdsa_verify_digest(&leaf_pub_u, &d32, &sig));

        // 4. DELETE_KEY -> forwards SVSB_OP_DELETE_KEY
        let mut del_req = CMD_KM_DELETE_KEY.to_le_bytes().to_vec();
        del_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![(
            CBOR_KEY_KEY_BLOB,
            CborVal::Bytes(key_blob),
        )])));
        let del_rsp = ta.handle_command(&del_req);
        assert_eq!(i32::from_le_bytes(del_rsp[0..4].try_into().unwrap()), 0);

        server.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn keymint_uses_os_entropy_for_nonces_and_rejects_invalid_storage_key_blob() {
        let cfg = KeyMintConfig::default();
        let mut ta1 = Sm8750KeyMintTa::from_config(cfg.clone());
        let mut ta2 = Sm8750KeyMintTa::from_config(cfg);

        // Two separate boots with the same container_seed must NOT reuse wrapping nonces
        let blob1 = ta1.build_key_blob(&[], &[0x42u8; 32], 0);
        let blob2 = ta2.build_key_blob(&[], &[0x42u8; 32], 0);
        assert_ne!(blob1, blob2, "wrapping nonces must use fresh OS CSPRNG entropy");

        // CMD_KEYMINT_CONVERT_STORAGE_KEY must fail closed on missing/corrupt blob
        let mut bad_req = CMD_KEYMINT_CONVERT_STORAGE_KEY.to_le_bytes().to_vec();
        bad_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![(
            CBOR_KEY_KEY_BLOB,
            CborVal::Bytes(b"not-a-valid-keyblob".to_vec()),
        )])));
        let rsp = ta1.handle_command(&bad_req);
        assert_eq!(i32::from_le_bytes(rsp[0..4].try_into().unwrap()), -33);
    }
}
