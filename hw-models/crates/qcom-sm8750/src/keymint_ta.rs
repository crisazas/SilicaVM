// SPDX-License-Identifier: GPL-3.0-only

//! Clean-room Qualcomm KeyMint v3 Trusted Application (`keymaster64`) engine
//! over MINK / `smcinvoke`.
//!
//! Speaks the exact CBOR wire protocol expected by stock SM8750 `libqtikeymint.so`
//! and `libkeymasterdeviceutils.so` (`KeymasterUtils::sendCmd`):
//!   - Request (`bi[0]`):  `[cmd_id: u32 LE][cbor_payload...]`
//!   - Response (`bo[0]`): `[status: i32 LE (0 = KM_ERROR_OK)][cbor_len: u32 LE][cbor_payload...]`
//!
//! Provides real AES-256-GCM (NIST FIPS 197 + SP 800-38D) and HMAC-SHA256
//! operations so Android `vold` FBE `/data` encryption, `keystore2`, and
//! `vendor.keymint-qti` boot cleanly on 100% untouched stock OEM ROMs.

use std::collections::BTreeMap;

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
const CMD_KM_DELETE_KEY: u32 = 0x210d;
const CMD_KM_BEGIN: u32 = 0x210f;
const CMD_KM_UPDATE: u32 = 0x2111;
const CMD_KM_FINISH: u32 = 0x2112;
const CMD_KM_ABORT_OPERATION: u32 = 0x2113;
const CMD_KM_UPGRADE_KEY: u32 = 0x2114;
const CMD_KM_CONFIGURE: u32 = 0x2116;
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

// Qualcomm KeyMint CBOR map integer keys (verified against `KeymasterSerialize`)
const CBOR_KEY_PARAMS: u64 = 0x16;
const CBOR_KEY_KEY_BLOB: u64 = 0x17;
const CBOR_KEY_CERT_COUNT: u64 = 0x20;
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

const KEY_BLOB_MAGIC_KMKD: u64 = 0x4b4d_4b44; // "KMKD"

// Android Keymaster tag constants
const KM_TAG_PURPOSE: u32 = 0x2000_0001;
const KM_TAG_ALGORITHM: u32 = 0x1000_0002;
#[allow(dead_code)]
const KM_TAG_KEY_SIZE: u32 = 0x3000_0003;
#[allow(dead_code)]
const KM_TAG_BLOCK_MODE: u32 = 0x2000_0004;
#[allow(dead_code)]
const KM_TAG_DIGEST: u32 = 0x2000_0005;
#[allow(dead_code)]
const KM_TAG_PADDING: u32 = 0x2000_0006;
const KM_TAG_MIN_MAC_LENGTH: u32 = 0x3000_0008;
const KM_TAG_ORIGIN: u32 = 0x1000_02be;
const KM_TAG_OS_VERSION: u32 = 0x3000_02c1;
const KM_TAG_OS_PATCHLEVEL: u32 = 0x3000_02c2;
const KM_TAG_NONCE: u32 = 0x9000_03e9;
const KM_TAG_ASSOCIATED_DATA: u32 = 0x9000_03e8;
const KM_TAG_MAC_LENGTH: u32 = 0x3000_03eb;

const KM_PURPOSE_ENCRYPT: u32 = 0;
const KM_PURPOSE_DECRYPT: u32 = 1;
const KM_PURPOSE_SIGN: u32 = 2;
const KM_PURPOSE_VERIFY: u32 = 3;

const KM_ALGORITHM_AES: u32 = 32;
const KM_ALGORITHM_HMAC: u32 = 128;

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
        6 => {
            // Skip CBOR semantic tag, decode tagged item
            cbor_decode_one(buf, pos)
        }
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
// Pure-Rust AES-256-GCM & SHA-256 / HMAC-SHA256 (FIPS 197 + SP 800-38D + FIPS 180-4)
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
        // ShiftRows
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
        // MixColumns (skip on final round)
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

#[rustfmt::skip]
const SHA256_K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (hv, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hv = hv.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in &k {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let ih = sha256(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    for b in &k {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&ih);
    sha256(&outer)
}

// ---------------------------------------------------------------------------
// Stateful KeyMint v3 TA (`keymaster64`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ActiveOperation {
    purpose: u32,
    algorithm: u32,
    key_material: [u8; 32],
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
    prng_state: u64,
    next_op_handle: u64,
    ops: BTreeMap<u64, ActiveOperation>,
    hmac_nonce: [u8; 32],
    shared_hmac_key: [u8; 32],
}

impl Default for Sm8750KeyMintTa {
    fn default() -> Self {
        let mut s = Self {
            os_version: 170000,
            os_patchlevel: 202611,
            prng_state: 0x511c_a830_2026_1101,
            next_op_handle: 0x1001,
            ops: BTreeMap::new(),
            hmac_nonce: [0u8; 32],
            shared_hmac_key: [0x5au8; 32],
        };
        s.fill_random(&mut s.hmac_nonce.clone());
        let mut nonce = [0u8; 32];
        s.fill_random(&mut nonce);
        s.hmac_nonce = nonce;
        s
    }
}

impl Sm8750KeyMintTa {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.prng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.prng_state = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        self.prng_state
    }

    fn fill_random(&mut self, dst: &mut [u8]) {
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

    /// Build a Qualcomm `parseKeyBlob`-compatible CBOR array:
    ///   `[0x4b4d4b44 ("KMKD"), version=3, flags=1, characteristics_cbor_bstr, raw_key_material_bstr]`
    fn build_key_blob(
        &self,
        requested_params: &[(u64, CborVal)],
        raw_key: &[u8; 32],
    ) -> Vec<u8> {
        let mut tee_params: Vec<(u64, CborVal)> = Vec::new();
        for (k, v) in requested_params {
            // `KeymasterSerialize::parseKeyParam` accepts tag types 1..=7 (ENUM,
            // ENUM_REP, UINT, UINT_REP, ULONG, DATE, BOOL) and 0xA (ULONG_REP),
            // and explicitly rejects type 0, 8 (BIGNUM), and 9 (BYTES — such as
            // KM_TAG_APPLICATION_ID / KM_TAG_APPLICATION_DATA) with -40
            // (KM_ERROR_INVALID_TAG). KeyMint spec also forbids echoing
            // APPLICATION_ID / APPLICATION_DATA in KeyCharacteristics.
            let tag_type = (*k >> 28) & 0xf;
            if *k <= u64::from(u32::MAX) && matches!(tag_type, 1..=7 | 0xa) {
                tee_params.push((*k, v.clone()));
            }
        }
        // Append standard TEE-enforced provenance tags expected by keystore2 & vold
        if !tee_params.iter().any(|(k, _)| *k == u64::from(KM_TAG_ORIGIN)) {
            tee_params.push((u64::from(KM_TAG_ORIGIN), CborVal::Uint(0))); // KM_ORIGIN_GENERATED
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

        // `deserializeCharacteristics` expects a CBOR Map keyed by security level:
        //   1 (KM_SECURITY_LEVEL_TRUSTED_ENVIRONMENT) => Map of TEE params
        //   0 (KM_SECURITY_LEVEL_SOFTWARE)            => Map of SW params (empty)
        let chars_cbor = cbor_to_bytes(&CborVal::Map(vec![
            (1, CborVal::Map(tee_params)),
            (0, CborVal::Map(Vec::new())),
        ]));

        cbor_to_bytes(&CborVal::Array(vec![
            CborVal::Uint(KEY_BLOB_MAGIC_KMKD),
            CborVal::Uint(3),
            CborVal::Uint(1),
            CborVal::Bytes(chars_cbor),
            CborVal::Bytes(raw_key.to_vec()),
        ]))
    }

    fn extract_key_from_blob(blob: &[u8]) -> Option<([u8; 32], u32, Vec<u8>)> {
        let mut pos = 0;
        let CborVal::Array(items) = cbor_decode_one(blob, &mut pos)? else {
            return None;
        };
        if items.len() < 5 {
            return None;
        }
        let chars_bytes = match &items[3] {
            CborVal::Bytes(b) => b.clone(),
            _ => Vec::new(),
        };
        let raw_key = match &items[4] {
            CborVal::Bytes(b) if b.len() >= 32 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&b[..32]);
                k
            }
            _ => return None,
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
        Some((raw_key, alg, chars_bytes))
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
                // status(4), major(1)=4, minor(1)=1, subminor(1)=0, pad(1)
                let mut out = vec![0u8; 16];
                out[4] = 4;
                out[5] = 1;
                out
            }
            CMD_LEGACY_SET_VERSION
            | CMD_LEGACY_GET_DATE_SUPPORT
            | CMD_KEYMINT_SET_VERSION
            | CMD_KM_DELETE_KEY
            | CMD_KM_EARLY_BOOT_ENDED_A
            | CMD_KM_EARLY_BOOT_ENDED_B
            | CMD_KM_DEVICE_LOCKED_A
            | CMD_KM_DEVICE_LOCKED_B => Self::frame_cbor_rsp(0, &cbor_to_bytes(&CborVal::Map(vec![]))),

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
                            self.os_patchlevel = *pl as u32;
                        }
                    }
                }
                Self::frame_cbor_rsp(0, &cbor_to_bytes(&CborVal::Map(vec![])))
            }

            CMD_KM_GET_HMAC_SHARING_PARAMS => {
                // `deserializeClientGetHmacParams` expects:
                //   Map { 0x29: bstr(seed), 0x2a: bstr(nonce_32B) }
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![
                    (CBOR_KEY_HMAC_SEED, CborVal::Bytes(Vec::new())),
                    (CBOR_KEY_HMAC_NONCE, CborVal::Bytes(self.hmac_nonce.to_vec())),
                ]));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_KM_COMPUTE_SHARED_HMAC | CMD_KM_COMPUTE_SHARED_HMAC_V2 => {
                // `deserializeClientComputeHmacParams` expects:
                //   Map { 0x2c: bstr(32-byte sharing check) }
                let check = hmac_sha256(&self.shared_hmac_key, b"KeymasterSharedMacValidation");
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![(
                    CBOR_KEY_HMAC_CHECK,
                    CborVal::Bytes(check.to_vec()),
                )]));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_LEGACY_GET_HMAC_PARAMS => {
                // Legacy hmac_sharing_params struct: status(4) + seed(32) + nonce(32)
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
                let req_map = cbor_decode_map(body);
                let mut key_material = [0u8; 32];
                // For importKey, Qualcomm `KeymasterSerialize::serializeKeymintImportKey`
                // encodes raw imported key bytes under a low CBOR map key (`< 0x100`, e.g.
                // `0x19` / `0x1a` / `0x17` / `0x23`), while Android key parameters all have
                // tag keys `>= 0x1000_0000`. Pick the imported key bytes (preferring exact
                // AES/HMAC lengths 32/24/16) instead of falling back to random bytes.
                let mut imported = false;
                if cmd == CMD_KEYMINT_IMPORT_KEY || cmd == CMD_KM_IMPORT_KEY {
                    let mut fallback_bytes: Option<&[u8]> = None;
                    for (k, v) in &req_map {
                        if *k < 0x100 {
                            if let CborVal::Bytes(b) = v {
                                if !b.is_empty() {
                                    if matches!(b.len(), 32 | 24 | 16) {
                                        let n = b.len().min(32);
                                        key_material[..n].copy_from_slice(&b[..n]);
                                        imported = true;
                                        break;
                                    }
                                    if fallback_bytes.is_none() {
                                        fallback_bytes = Some(b.as_slice());
                                    }
                                }
                            }
                        }
                    }
                    if !imported {
                        if let Some(b) = fallback_bytes {
                            let n = b.len().min(32);
                            key_material[..n].copy_from_slice(&b[..n]);
                            imported = true;
                        }
                    }
                }
                if !imported {
                    self.fill_random(&mut key_material);
                }

                let key_blob = self.build_key_blob(&req_map, &key_material);
                // `deserializeKeyCreationResult` expects:
                //   Map { 0x17: bstr(key_blob), 0x20: uint(cert_count = 0) }
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![
                    (CBOR_KEY_KEY_BLOB, CborVal::Bytes(key_blob)),
                    (CBOR_KEY_CERT_COUNT, CborVal::Uint(0)),
                ]));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            CMD_KEYMINT_BEGIN | CMD_KM_BEGIN => {
                let req_map = cbor_decode_map(body);
                let mut purpose = KM_PURPOSE_ENCRYPT;
                let mut blob_bytes = Vec::new();
                let mut given_nonce: Option<[u8; 12]> = None;
                let mut tag_len_bytes = 16usize;

                // Extract purpose (first non-param uint or KM_TAG_PURPOSE), key_blob (0x17), nonce, mac_len
                for (k, v) in &req_map {
                    match (*k, v) {
                        (CBOR_KEY_KEY_BLOB, CborVal::Bytes(b)) => blob_bytes = b.clone(),
                        (0x01..=0x15, CborVal::Uint(p)) if *p <= 6 => purpose = *p as u32,
                        (k_tag, CborVal::Uint(p)) if k_tag == u64::from(KM_TAG_PURPOSE) => {
                            purpose = *p as u32;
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
                // Check purpose encoded as first top-level uint in `serializeClientBegin`
                // (`serializeClientBegin` writes purpose with key 0x00 or first param!)
                if let Some((_, CborVal::Uint(p))) = req_map.first() {
                    if *p <= 6 && req_map[0].0 != CBOR_KEY_PARAMS {
                        purpose = *p as u32;
                    }
                }
                // If caller passed a NONCE, it's typically DECRYPT unless purpose explicitly set
                if given_nonce.is_some() && !req_map.iter().any(|(k, _)| *k == u64::from(KM_TAG_PURPOSE) || *k < 0x16) {
                    purpose = KM_PURPOSE_DECRYPT;
                }

                let (key_material, algorithm) =
                    match Self::extract_key_from_blob(&blob_bytes) {
                        Some((k, a, _)) => (k, a),
                        None => return Self::frame_cbor_rsp(-33, &[]), // KM_ERROR_INVALID_KEY_BLOB
                    };

                let handle = self.next_op_handle;
                self.next_op_handle += 1;

                // `deserializeClientBegin` reads 0x16 (out_param_count) + any
                // output KeyParams FIRST, then 0x22 (op_handle) LAST.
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
                    // Android `vold` (`encryptWithKeystoreKey`) expects AES-GCM
                    // `update(plaintext)` to emit the ciphertext bytes immediately
                    // and `finish()` to emit ONLY the 16-byte GCM authentication tag.
                    if op.algorithm == KM_ALGORITHM_AES && op.purpose == KM_PURPOSE_ENCRYPT {
                        let full = aes256_gcm_encrypt(
                            &op.key_material,
                            &op.nonce,
                            &op.aad,
                            &op.input,
                        );
                        out_chunk.extend_from_slice(&full[op.emitted_ct_len..op.input.len()]);
                        op.emitted_ct_len = op.input.len();
                    } else if op.algorithm == KM_ALGORITHM_AES
                        && op.purpose == KM_PURPOSE_DECRYPT
                        && !op.decrypted_and_verified
                    {
                        // Android `vold` (`decryptWithKeystoreKey`) sends `ciphertext || mac`
                        // in `update()` and then calls `finish(empty)` ignoring `finish()`'s
                        // output buffer. Emit plaintext from `update()` only after full
                        // GCM authentication succeeds.
                        if let Some(pt) = aes256_gcm_decrypt(
                            &op.key_material,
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

                let output = match (op.algorithm, op.purpose) {
                    (KM_ALGORITHM_AES, KM_PURPOSE_ENCRYPT) => {
                        let full = aes256_gcm_encrypt(
                            &op.key_material,
                            &op.nonce,
                            &op.aad,
                            &op.input,
                        );
                        // Emit any un-emitted ciphertext bytes followed by the GCM tag
                        // (when all plaintext was sent via `update()`, this is exactly
                        // the 16-byte authentication tag expected by `vold`).
                        let tag_start = op.input.len();
                        let tag_end = tag_start + op.tag_len_bytes.min(16);
                        let mut res = Vec::with_capacity(tag_end - op.emitted_ct_len);
                        res.extend_from_slice(&full[op.emitted_ct_len..tag_end]);
                        res
                    }
                    (KM_ALGORITHM_AES, KM_PURPOSE_DECRYPT) => {
                        if op.decrypted_and_verified && data.is_empty() {
                            Vec::new()
                        } else {
                            match aes256_gcm_decrypt(
                                &op.key_material,
                                &op.nonce,
                                &op.aad,
                                &op.input,
                                op.tag_len_bytes,
                            ) {
                                Some(pt) => pt,
                                None => return Self::frame_cbor_rsp(-30, &[]), // KM_ERROR_VERIFICATION_FAILED
                            }
                        }
                    }
                    (KM_ALGORITHM_HMAC, KM_PURPOSE_SIGN) => {
                        hmac_sha256(&op.key_material, &op.input).to_vec()
                    }
                    (KM_ALGORITHM_HMAC, KM_PURPOSE_VERIFY) => {
                        let expected = hmac_sha256(&op.key_material, &op.input);
                        if sig.len() == 32 && expected.as_slice() == sig.as_slice() {
                            Vec::new()
                        } else {
                            return Self::frame_cbor_rsp(-30, &[]);
                        }
                    }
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
                            if let Some((_, _, chars)) = Self::extract_key_from_blob(b) {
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
                // Derive a deterministic 64-byte ephemeral inline-crypto key
                // from the wrapped "KMKD" storage keyblob.
                let req_map = cbor_decode_map(body);
                let mut seed = [0x33u8; 32];
                for (k, v) in &req_map {
                    if *k == CBOR_KEY_KEY_BLOB {
                        if let CborVal::Bytes(b) = v {
                            if let Some((raw, _, _)) = Self::extract_key_from_blob(b) {
                                seed = raw;
                            }
                        }
                    }
                }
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
                let rsp_cbor = cbor_to_bytes(&CborVal::Map(vec![(
                    CBOR_KEY_OUTPUT_DATA,
                    CborVal::Bytes(vec![0u8; 32]),
                )]));
                Self::frame_cbor_rsp(0, &rsp_cbor)
            }

            _ => Self::frame_cbor_rsp(0, &cbor_to_bytes(&CborVal::Map(vec![]))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Tamper 1 bit -> must reject
        ct[0] ^= 1;
        assert!(aes256_gcm_decrypt(&key, &nonce, aad, &ct, 16).is_none());
    }

    #[test]
    fn aes_256_gcm_matches_nist_sp_800_38d_vectors_and_import_key() {
        // NIST SP 800-38D Test Case 14 (256-bit zero key, 96-bit zero IV, 16-byte zero PT)
        let key14 = [0u8; 32];
        let iv14 = [0u8; 12];
        let pt14 = [0u8; 16];
        let out14 = aes256_gcm_encrypt(&key14, &iv14, &[], &pt14);
        assert_eq!(
            &out14[..16],
            &[
                0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
                0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18,
            ]
        );
        assert_eq!(
            &out14[16..32],
            &[
                0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
                0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19,
            ]
        );

        // NIST SP 800-38D Test Case 15 (non-zero key/IV/PT) via CMD_KEYMINT_IMPORT_KEY
        // (matching Android `SyntheticPasswordCrypto.createBlob()` -> `KeyStore.setEntry()`).
        let key15: [u8; 32] = [
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
            0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
            0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
        ];
        let iv15: [u8; 12] = [
            0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
        ];
        let pt15: Vec<u8> = vec![
            0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5,
            0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
            0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda,
            0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
            0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53,
            0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
            0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57,
            0xba, 0x63, 0x7b, 0x39, 0x1a, 0xaf, 0xd2, 0x55,
        ];
        let ct_and_tag15: Vec<u8> = vec![
            0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07,
            0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42, 0x7d,
            0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9,
            0x75, 0x98, 0xa2, 0xbd, 0x25, 0x55, 0xd1, 0xaa,
            0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d,
            0xa7, 0xb0, 0x8b, 0x10, 0x56, 0x82, 0x88, 0x38,
            0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a,
            0xbc, 0xc9, 0xf6, 0x62, 0x89, 0x80, 0x15, 0xad,
            0xb0, 0x94, 0xda, 0xc5, 0xd9, 0x34, 0x71, 0xbd,
            0xec, 0x1a, 0x50, 0x22, 0x70, 0xe3, 0xcc, 0x6c,
        ];

        let mut ta = Sm8750KeyMintTa::default();
        let mut imp_req = CMD_KEYMINT_IMPORT_KEY.to_le_bytes().to_vec();
        imp_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_PARAMS, CborVal::Uint(3)),
            (u64::from(KM_TAG_ALGORITHM), CborVal::Uint(u64::from(KM_ALGORITHM_AES))),
            (u64::from(KM_TAG_KEY_SIZE), CborVal::Uint(256)),
            (u64::from(KM_TAG_PURPOSE), CborVal::Uint(u64::from(KM_PURPOSE_DECRYPT))),
            (0x18, CborVal::Uint(3)), // KM_KEY_FORMAT_RAW
            (0x19, CborVal::Bytes(key15.to_vec())), // imported raw key bytes
        ])));
        let imp_rsp = ta.handle_command(&imp_req);
        assert_eq!(i32::from_le_bytes(imp_rsp[0..4].try_into().unwrap()), 0);
        let imp_map = cbor_decode_map(&imp_rsp[8..]);
        let key_blob = imp_map
            .iter()
            .find(|(k, _)| *k == CBOR_KEY_KEY_BLOB)
            .and_then(|(_, v)| match v {
                CborVal::Bytes(b) => Some(b.clone()),
                _ => None,
            })
            .unwrap();
        let (extracted, alg, _) = Sm8750KeyMintTa::extract_key_from_blob(&key_blob).unwrap();
        assert_eq!(extracted, key15);
        assert_eq!(alg, KM_ALGORITHM_AES);

        // Decrypt NIST ciphertext with imported key through KeyMint BEGIN -> UPDATE -> FINISH
        let mut beg_req = CMD_KEYMINT_BEGIN.to_le_bytes().to_vec();
        beg_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_PARAMS, CborVal::Uint(3)),
            (u64::from(KM_TAG_PURPOSE), CborVal::Uint(u64::from(KM_PURPOSE_DECRYPT))),
            (u64::from(KM_TAG_NONCE), CborVal::Bytes(iv15.to_vec())),
            (u64::from(KM_TAG_MAC_LENGTH), CborVal::Uint(128)),
            (CBOR_KEY_KEY_BLOB, CborVal::Bytes(key_blob)),
        ])));
        let beg_rsp = ta.handle_command(&beg_req);
        assert_eq!(i32::from_le_bytes(beg_rsp[0..4].try_into().unwrap()), 0);
        let beg_map = cbor_decode_map(&beg_rsp[8..]);
        let op_handle = beg_map
            .iter()
            .find(|(k, _)| *k == CBOR_KEY_OP_HANDLE)
            .and_then(|(_, v)| match v {
                CborVal::Uint(h) => Some(*h),
                _ => None,
            })
            .unwrap();

        let mut upd_req = CMD_KEYMINT_UPDATE.to_le_bytes().to_vec();
        upd_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_OP_HANDLE, CborVal::Uint(op_handle)),
            (CBOR_KEY_INPUT_DATA, CborVal::Bytes(ct_and_tag15)),
        ])));
        let upd_rsp = ta.handle_command(&upd_req);
        assert_eq!(i32::from_le_bytes(upd_rsp[0..4].try_into().unwrap()), 0);
        let upd_map = cbor_decode_map(&upd_rsp[8..]);
        let recovered = upd_map
            .iter()
            .find(|(k, _)| *k == CBOR_KEY_OUTPUT_DATA)
            .and_then(|(_, v)| match v {
                CborVal::Bytes(b) => Some(b.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(recovered, pt15);
    }

    #[test]
    fn keymint_generate_begin_update_finish_fbe_flow() {
        let mut ta = Sm8750KeyMintTa::default();

        // 1. generateKey (AES-256-GCM)
        let mut gen_req = CMD_KEYMINT_GENERATE_KEY.to_le_bytes().to_vec();
        gen_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_PARAMS, CborVal::Uint(4)),
            (u64::from(KM_TAG_ALGORITHM), CborVal::Uint(u64::from(KM_ALGORITHM_AES))),
            (u64::from(KM_TAG_KEY_SIZE), CborVal::Uint(256)),
            (u64::from(KM_TAG_PURPOSE), CborVal::Uint(u64::from(KM_PURPOSE_ENCRYPT))),
            (u64::from(KM_TAG_PURPOSE), CborVal::Uint(u64::from(KM_PURPOSE_DECRYPT))),
        ])));
        let gen_rsp = ta.handle_command(&gen_req);
        assert_eq!(i32::from_le_bytes(gen_rsp[0..4].try_into().unwrap()), 0);
        let gen_map = cbor_decode_map(&gen_rsp[8..]);
        let key_blob = gen_map
            .iter()
            .find(|(k, _)| *k == CBOR_KEY_KEY_BLOB)
            .and_then(|(_, v)| match v {
                CborVal::Bytes(b) => Some(b.clone()),
                _ => None,
            })
            .unwrap();
        assert!(Sm8750KeyMintTa::extract_key_from_blob(&key_blob).is_some());

        // 2. begin(ENCRYPT)
        let mut beg_req = CMD_KEYMINT_BEGIN.to_le_bytes().to_vec();
        beg_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (0, CborVal::Uint(u64::from(KM_PURPOSE_ENCRYPT))),
            (CBOR_KEY_KEY_BLOB, CborVal::Bytes(key_blob.clone())),
            (CBOR_KEY_PARAMS, CborVal::Uint(0)),
        ])));
        let beg_rsp = ta.handle_command(&beg_req);
        assert_eq!(i32::from_le_bytes(beg_rsp[0..4].try_into().unwrap()), 0);
        let beg_map = cbor_decode_map(&beg_rsp[8..]);
        let op_handle = beg_map
            .iter()
            .find(|(k, _)| *k == CBOR_KEY_OP_HANDLE)
            .and_then(|(_, v)| match v {
                CborVal::Uint(h) => Some(*h),
                _ => None,
            })
            .unwrap();
        let nonce = beg_map
            .iter()
            .find(|(k, _)| *k == u64::from(KM_TAG_NONCE))
            .and_then(|(_, v)| match v {
                CborVal::Bytes(b) => Some(b.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(nonce.len(), 12);

        // 3. update(ENCRYPT) -> ciphertext, then finish(ENCRYPT) -> 16-byte GCM MAC
        let secret = b"Android-FBE-DE-Key-Material-32B!";
        let mut upd_req = CMD_KEYMINT_UPDATE.to_le_bytes().to_vec();
        upd_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_OP_HANDLE, CborVal::Uint(op_handle)),
            (CBOR_KEY_INPUT_DATA, CborVal::Bytes(secret.to_vec())),
        ])));
        let upd_rsp = ta.handle_command(&upd_req);
        assert_eq!(i32::from_le_bytes(upd_rsp[0..4].try_into().unwrap()), 0);
        let upd_map = cbor_decode_map(&upd_rsp[8..]);
        let ct_part = upd_map
            .iter()
            .find(|(k, _)| *k == CBOR_KEY_OUTPUT_DATA)
            .and_then(|(_, v)| match v {
                CborVal::Bytes(b) => Some(b.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(ct_part.len(), secret.len());

        let mut fin_req = CMD_KEYMINT_FINISH.to_le_bytes().to_vec();
        fin_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![(
            CBOR_KEY_OP_HANDLE,
            CborVal::Uint(op_handle),
        )])));
        let fin_rsp = ta.handle_command(&fin_req);
        assert_eq!(i32::from_le_bytes(fin_rsp[0..4].try_into().unwrap()), 0);
        let fin_map = cbor_decode_map(&fin_rsp[8..]);
        let mac_part = fin_map
            .iter()
            .find(|(k, _)| *k == CBOR_KEY_OUTPUT_DATA)
            .and_then(|(_, v)| match v {
                CborVal::Bytes(b) => Some(b.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(mac_part.len(), 16);
        let mut ct = ct_part;
        ct.extend_from_slice(&mac_part);

        // 4. begin(DECRYPT) + finish(DECRYPT)
        let mut dbeg_req = CMD_KEYMINT_BEGIN.to_le_bytes().to_vec();
        dbeg_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (0, CborVal::Uint(u64::from(KM_PURPOSE_DECRYPT))),
            (CBOR_KEY_KEY_BLOB, CborVal::Bytes(key_blob)),
            (CBOR_KEY_PARAMS, CborVal::Uint(1)),
            (u64::from(KM_TAG_NONCE), CborVal::Bytes(nonce)),
        ])));
        let dbeg_rsp = ta.handle_command(&dbeg_req);
        let dbeg_map = cbor_decode_map(&dbeg_rsp[8..]);
        let dop = dbeg_map
            .iter()
            .find(|(k, _)| *k == CBOR_KEY_OP_HANDLE)
            .and_then(|(_, v)| match v {
                CborVal::Uint(h) => Some(*h),
                _ => None,
            })
            .unwrap();
        let mut dfin_req = CMD_KEYMINT_FINISH.to_le_bytes().to_vec();
        dfin_req.extend_from_slice(&cbor_to_bytes(&CborVal::Map(vec![
            (CBOR_KEY_OP_HANDLE, CborVal::Uint(dop)),
            (CBOR_KEY_INPUT_DATA, CborVal::Bytes(ct)),
        ])));
        let dfin_rsp = ta.handle_command(&dfin_req);
        assert_eq!(i32::from_le_bytes(dfin_rsp[0..4].try_into().unwrap()), 0);
        let dfin_map = cbor_decode_map(&dfin_rsp[8..]);
        let recovered = dfin_map
            .iter()
            .find(|(k, _)| *k == CBOR_KEY_OUTPUT_DATA)
            .and_then(|(_, v)| match v {
                CborVal::Bytes(b) => Some(b.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(recovered, secret);
    }
}
