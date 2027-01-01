// SPDX-License-Identifier: GPL-3.0-only

//! Zero-dependency pure-Rust asymmetric cryptography and X.509 v3 Android Key
//! Attestation (KeyMint v3, OID `1.3.6.1.4.1.11129.2.1.17`) engine for
//! Qualcomm SM8750 `keymaster64` TA.
//!
//! Implements:
//!   - FIPS 180-4 SHA-256, SHA-384, SHA-512, HMAC-SHA256, HKDF-SHA256
//!   - NIST P-256 (`secp256r1`) ECDSA keygen, RFC 6979 deterministic signing,
//!     and signature verification
//!   - Pure-Rust arbitrary-precision `BigUint` + RSA (2048-bit keygen, CRT-accelerated
//!     RSASSA-PKCS1-v1_5 and RSASSA-PSS signing and verification)
//!   - Base64 + PEM/DER parsers for SEC1 EC, PKCS#1 RSA, PKCS#8 private keys,
//!     and X.509 v3 Subject/Issuer DN extraction (for `keybox.xml` runtime chains)
//!   - ASN.1 DER X.509 v3 certificate builder with KeyMint v3 `KeyDescription`
//!     attestation extension (`RootOfTrust`, `VerifiedBootState::Verified`,
//!     `deviceLocked = true`, `verifiedBootHash = androidboot.vbmeta.digest`).

// ---------------------------------------------------------------------------
// SHA-256 / SHA-384 / SHA-512 / HMAC-SHA256 / HKDF-SHA256 (FIPS 180-4)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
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
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

fn sha512_core(data: &[u8], init: [u64; 8]) -> [u64; 8] {
    let mut h = init;
    let bit_len = (data.len() as u128) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 128) != 112 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(chunk[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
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
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h
}

pub fn sha384(data: &[u8]) -> [u8; 48] {
    let h = sha512_core(
        data,
        [
            0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
            0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
        ],
    );
    let mut out = [0u8; 48];
    for i in 0..6 {
        out[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let h = sha512_core(
        data,
        [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ],
    );
    let mut out = [0u8; 64];
    for i in 0..8 {
        out[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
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

pub fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac_sha256(salt, ikm);
    let mut msg = Vec::with_capacity(info.len() + 1);
    msg.extend_from_slice(info);
    msg.push(0x01);
    hmac_sha256(&prk, &msg)
}

// ---------------------------------------------------------------------------
// 256-bit Fixed-Width Modular Arithmetic for NIST P-256 (secp256r1)
// ---------------------------------------------------------------------------

type U256 = [u64; 4]; // little-endian limbs: limbs[0] is LSB

/// NIST P-256 field prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1
const P256_P: U256 = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

/// NIST P-256 curve order n
const P256_N: U256 = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

/// NIST P-256 b coefficient
const P256_B: U256 = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

/// NIST P-256 base point G = (Gx, Gy)
const P256_GX: U256 = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];

const P256_GY: U256 = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];

const U256_ZERO: U256 = [0, 0, 0, 0];
const U256_ONE: U256 = [1, 0, 0, 0];

fn u256_from_be_bytes(b: &[u8; 32]) -> U256 {
    [
        u64::from_be_bytes(b[24..32].try_into().unwrap()),
        u64::from_be_bytes(b[16..24].try_into().unwrap()),
        u64::from_be_bytes(b[8..16].try_into().unwrap()),
        u64::from_be_bytes(b[0..8].try_into().unwrap()),
    ]
}

fn u256_to_be_bytes(a: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a[3].to_be_bytes());
    out[8..16].copy_from_slice(&a[2].to_be_bytes());
    out[16..24].copy_from_slice(&a[1].to_be_bytes());
    out[24..32].copy_from_slice(&a[0].to_be_bytes());
    out
}

fn u256_is_zero(a: &U256) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

fn u256_cmp(a: &U256, b: &U256) -> core::cmp::Ordering {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    core::cmp::Ordering::Equal
}

fn u256_add_raw(a: &U256, b: &U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry != 0)
}

fn u256_sub_raw(a: &U256, b: &U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let diff = i128::from(a[i]) - i128::from(b[i]) - borrow;
        if diff < 0 {
            out[i] = (diff + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            out[i] = diff as u64;
            borrow = 0;
        }
    }
    (out, borrow != 0)
}

fn u256_add_mod(a: &U256, b: &U256, m: &U256) -> U256 {
    let (s, carry) = u256_add_raw(a, b);
    if carry || u256_cmp(&s, m) != core::cmp::Ordering::Less {
        u256_sub_raw(&s, m).0
    } else {
        s
    }
}

fn u256_sub_mod(a: &U256, b: &U256, m: &U256) -> U256 {
    let (d, borrow) = u256_sub_raw(a, b);
    if borrow {
        u256_add_raw(&d, m).0
    } else {
        d
    }
}

/// General exact 256x256 -> 512 bit multiplication followed by exact modular reduction mod `m`.
fn u256_mul_mod(a: &U256, b: &U256, m: &U256) -> U256 {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = u128::from(a[i]) * u128::from(b[j]) + u128::from(prod[i + j]) + carry;
            prod[i + j] = v as u64;
            carry = v >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    // Bit-by-bit modular reduction of the 512-bit product (always exact for any 256-bit modulus m)
    let mut rem = [0u64; 4];
    for limb_idx in (0..8).rev() {
        let limb = prod[limb_idx];
        for bit in (0..64).rev() {
            // rem = (rem << 1) | ((limb >> bit) & 1)
            let carry = (rem[3] >> 63) != 0;
            rem[3] = (rem[3] << 1) | (rem[2] >> 63);
            rem[2] = (rem[2] << 1) | (rem[1] >> 63);
            rem[1] = (rem[1] << 1) | (rem[0] >> 63);
            rem[0] = (rem[0] << 1) | ((limb >> bit) & 1);
            if carry || u256_cmp(&rem, m) != core::cmp::Ordering::Less {
                rem = u256_sub_raw(&rem, m).0;
            }
        }
    }
    rem
}

fn u256_pow_mod(mut base: U256, exp: &U256, m: &U256) -> U256 {
    let mut res = U256_ONE;
    for limb_idx in 0..4 {
        let limb = exp[limb_idx];
        for bit in 0..64 {
            if ((limb >> bit) & 1) != 0 {
                res = u256_mul_mod(&res, &base, m);
            }
            base = u256_mul_mod(&base, &base, m);
        }
    }
    res
}

/// Fermat modular inverse a^(m-2) mod m (valid for prime m: P256_P and P256_N).
fn u256_inv_mod_prime(a: &U256, m: &U256) -> U256 {
    let (exp, _) = u256_sub_raw(m, &[2, 0, 0, 0]);
    u256_pow_mod(*a, &exp, m)
}

#[derive(Clone, Copy, Debug)]
struct P256Jac {
    x: U256,
    y: U256,
    z: U256,
}

impl P256Jac {
    const INFINITY: Self = Self {
        x: U256_ZERO,
        y: U256_ONE,
        z: U256_ZERO,
    };

    fn from_affine(x: U256, y: U256) -> Self {
        Self { x, y, z: U256_ONE }
    }

    fn is_inf(&self) -> bool {
        u256_is_zero(&self.z)
    }

    fn to_affine(&self) -> Option<(U256, U256)> {
        if self.is_inf() {
            return None;
        }
        let z_inv = u256_inv_mod_prime(&self.z, &P256_P);
        let z2 = u256_mul_mod(&z_inv, &z_inv, &P256_P);
        let z3 = u256_mul_mod(&z2, &z_inv, &P256_P);
        let ax = u256_mul_mod(&self.x, &z2, &P256_P);
        let ay = u256_mul_mod(&self.y, &z3, &P256_P);
        Some((ax, ay))
    }

    /// Standard Jacobian point doubling for a = -3 (NIST P-256).
    fn double(&self) -> Self {
        if self.is_inf() || u256_is_zero(&self.y) {
            return Self::INFINITY;
        }
        let p = &P256_P;
        let delta = u256_mul_mod(&self.z, &self.z, p);
        let gamma = u256_mul_mod(&self.y, &self.y, p);
        let beta = u256_mul_mod(&self.x, &gamma, p);

        // alpha = 3 * (X - delta) * (X + delta)
        let x_minus_d = u256_sub_mod(&self.x, &delta, p);
        let x_plus_d = u256_add_mod(&self.x, &delta, p);
        let t = u256_mul_mod(&x_minus_d, &x_plus_d, p);
        let t2 = u256_add_mod(&t, &t, p);
        let alpha = u256_add_mod(&t2, &t, p);

        // X3 = alpha^2 - 8*beta
        let alpha2 = u256_mul_mod(&alpha, &alpha, p);
        let beta2 = u256_add_mod(&beta, &beta, p);
        let beta4 = u256_add_mod(&beta2, &beta2, p);
        let beta8 = u256_add_mod(&beta4, &beta4, p);
        let x3 = u256_sub_mod(&alpha2, &beta8, p);

        // Z3 = (Y + Z)^2 - gamma - delta
        let y_plus_z = u256_add_mod(&self.y, &self.z, p);
        let yz2 = u256_mul_mod(&y_plus_z, &y_plus_z, p);
        let z3 = u256_sub_mod(&u256_sub_mod(&yz2, &gamma, p), &delta, p);

        // Y3 = alpha * (4*beta - X3) - 8*gamma^2
        let g2 = u256_mul_mod(&gamma, &gamma, p);
        let g2_2 = u256_add_mod(&g2, &g2, p);
        let g2_4 = u256_add_mod(&g2_2, &g2_2, p);
        let g2_8 = u256_add_mod(&g2_4, &g2_4, p);
        let y3 = u256_sub_mod(
            &u256_mul_mod(&alpha, &u256_sub_mod(&beta4, &x3, p), p),
            &g2_8,
            p,
        );
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Standard Jacobian point addition.
    fn add(&self, other: &Self) -> Self {
        if self.is_inf() {
            return *other;
        }
        if other.is_inf() {
            return *self;
        }
        let p = &P256_P;
        let z1z1 = u256_mul_mod(&self.z, &self.z, p);
        let z2z2 = u256_mul_mod(&other.z, &other.z, p);
        let u1 = u256_mul_mod(&self.x, &z2z2, p);
        let u2 = u256_mul_mod(&other.x, &z1z1, p);
        let s1 = u256_mul_mod(&self.y, &u256_mul_mod(&other.z, &z2z2, p), p);
        let s2 = u256_mul_mod(&other.y, &u256_mul_mod(&self.z, &z1z1, p), p);

        let h = u256_sub_mod(&u2, &u1, p);
        let r = u256_sub_mod(&s2, &s1, p);
        if u256_is_zero(&h) {
            if u256_is_zero(&r) {
                return self.double();
            }
            return Self::INFINITY;
        }
        let hh = u256_mul_mod(&h, &h, p);
        let hhh = u256_mul_mod(&h, &hh, p);
        let v = u256_mul_mod(&u1, &hh, p);

        let r2 = u256_mul_mod(&r, &r, p);
        let v2 = u256_add_mod(&v, &v, p);
        let x3 = u256_sub_mod(&u256_sub_mod(&r2, &hhh, p), &v2, p);

        let y3 = u256_sub_mod(
            &u256_mul_mod(&r, &u256_sub_mod(&v, &x3, p), p),
            &u256_mul_mod(&s1, &hhh, p),
            p,
        );
        let z3 = u256_mul_mod(&u256_mul_mod(&self.z, &other.z, p), &h, p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn scalar_mul(&self, k: &U256) -> Self {
        let mut acc = Self::INFINITY;
        let mut cur = *self;
        for limb_idx in 0..4 {
            let limb = k[limb_idx];
            for bit in 0..64 {
                if ((limb >> bit) & 1) != 0 {
                    acc = acc.add(&cur);
                }
                cur = cur.double();
            }
        }
        acc
    }
}

fn p256_is_on_curve(x: &U256, y: &U256) -> bool {
    if u256_cmp(x, &P256_P) != core::cmp::Ordering::Less
        || u256_cmp(y, &P256_P) != core::cmp::Ordering::Less
    {
        return false;
    }
    let p = &P256_P;
    let lhs = u256_mul_mod(y, y, p);
    let x2 = u256_mul_mod(x, x, p);
    let x3 = u256_mul_mod(&x2, x, p);
    let x_plus_x = u256_add_mod(x, x, p);
    let x3_m3x = u256_sub_mod(&x3, &u256_add_mod(&x_plus_x, x, p), p);
    let rhs = u256_add_mod(&x3_m3x, &P256_B, p);
    lhs == rhs
}

/// Derive a valid P-256 scalar in `1..n` from a 32-byte seed.
pub fn p256_scalar_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut s = u256_from_be_bytes(seed);
    while u256_is_zero(&s) || u256_cmp(&s, &P256_N) != core::cmp::Ordering::Less {
        if u256_cmp(&s, &P256_N) != core::cmp::Ordering::Less {
            s = u256_sub_raw(&s, &P256_N).0;
        }
        if u256_is_zero(&s) {
            s = U256_ONE;
        }
    }
    u256_to_be_bytes(&s)
}

/// Compute uncompressed SEC1 public key (`0x04 || X || Y`, 65 bytes) for a P-256 private scalar.
pub fn p256_public_from_private(priv_bytes: &[u8; 32]) -> Option<[u8; 65]> {
    let d = u256_from_be_bytes(priv_bytes);
    if u256_is_zero(&d) || u256_cmp(&d, &P256_N) != core::cmp::Ordering::Less {
        return None;
    }
    let g = P256Jac::from_affine(P256_GX, P256_GY);
    let (qx, qy) = g.scalar_mul(&d).to_affine()?;
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&u256_to_be_bytes(&qx));
    out[33..65].copy_from_slice(&u256_to_be_bytes(&qy));
    Some(out)
}

/// RFC 6979 deterministic nonce generation (HMAC-SHA256) for NIST P-256.
fn rfc6979_p256_nonce(priv_bytes: &[u8; 32], hash_bytes: &[u8; 32]) -> U256 {
    let mut z = u256_from_be_bytes(hash_bytes);
    if u256_cmp(&z, &P256_N) != core::cmp::Ordering::Less {
        z = u256_sub_raw(&z, &P256_N).0;
    }
    let h1 = u256_to_be_bytes(&z);

    let mut v = [0x01u8; 32];
    let mut k = [0x00u8; 32];

    let mut buf = Vec::with_capacity(32 + 1 + 32 + 32);
    buf.extend_from_slice(&v);
    buf.push(0x00);
    buf.extend_from_slice(priv_bytes);
    buf.extend_from_slice(&h1);
    k = hmac_sha256(&k, &buf);
    v = hmac_sha256(&k, &v);

    buf.clear();
    buf.extend_from_slice(&v);
    buf.push(0x01);
    buf.extend_from_slice(priv_bytes);
    buf.extend_from_slice(&h1);
    k = hmac_sha256(&k, &buf);
    v = hmac_sha256(&k, &v);

    for _ in 0..32 {
        v = hmac_sha256(&k, &v);
        let cand = u256_from_be_bytes(&v);
        if !u256_is_zero(&cand) && u256_cmp(&cand, &P256_N) == core::cmp::Ordering::Less {
            return cand;
        }
        buf.clear();
        buf.extend_from_slice(&v);
        buf.push(0x00);
        k = hmac_sha256(&k, &buf);
        v = hmac_sha256(&k, &v);
    }
    U256_ONE
}

/// Sign a pre-hashed 32-byte digest with NIST P-256 ECDSA (RFC 6979) and return
/// canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
pub fn p256_ecdsa_sign_digest(priv_bytes: &[u8; 32], digest: &[u8; 32]) -> Option<Vec<u8>> {
    let d = u256_from_be_bytes(priv_bytes);
    if u256_is_zero(&d) || u256_cmp(&d, &P256_N) != core::cmp::Ordering::Less {
        return None;
    }
    let mut z = u256_from_be_bytes(digest);
    if u256_cmp(&z, &P256_N) != core::cmp::Ordering::Less {
        z = u256_sub_raw(&z, &P256_N).0;
    }
    let k = rfc6979_p256_nonce(priv_bytes, digest);
    let g = P256Jac::from_affine(P256_GX, P256_GY);
    let (rx, _) = g.scalar_mul(&k).to_affine()?;
    let r = if u256_cmp(&rx, &P256_N) != core::cmp::Ordering::Less {
        u256_sub_raw(&rx, &P256_N).0
    } else {
        rx
    };
    if u256_is_zero(&r) {
        return None;
    }
    let k_inv = u256_inv_mod_prime(&k, &P256_N);
    let rd = u256_mul_mod(&r, &d, &P256_N);
    let z_plus_rd = u256_add_mod(&z, &rd, &P256_N);
    let s = u256_mul_mod(&k_inv, &z_plus_rd, &P256_N);
    if u256_is_zero(&s) {
        return None;
    }

    let r_bytes = u256_to_be_bytes(&r);
    let s_bytes = u256_to_be_bytes(&s);
    let mut seq_body = Vec::with_capacity(72);
    der_push_uint_bytes(&mut seq_body, &r_bytes);
    der_push_uint_bytes(&mut seq_body, &s_bytes);
    Some(der_wrap(0x30, &seq_body))
}

/// Verify an ASN.1 DER ECDSA signature over a 32-byte digest against an uncompressed
/// 65-byte NIST P-256 public key.
pub fn p256_ecdsa_verify_digest(
    pub_uncompressed: &[u8; 65],
    digest: &[u8; 32],
    der_sig: &[u8],
) -> bool {
    if pub_uncompressed[0] != 0x04 {
        return false;
    }
    let qx = u256_from_be_bytes(pub_uncompressed[1..33].try_into().unwrap());
    let qy = u256_from_be_bytes(pub_uncompressed[33..65].try_into().unwrap());
    if !p256_is_on_curve(&qx, &qy) {
        return false;
    }

    let Some((r_slice, s_slice)) = parse_ecdsa_der_sig(der_sig) else {
        return false;
    };
    let Some(r) = bytes_be_to_u256(r_slice) else {
        return false;
    };
    let Some(s) = bytes_be_to_u256(s_slice) else {
        return false;
    };
    if u256_is_zero(&r)
        || u256_cmp(&r, &P256_N) != core::cmp::Ordering::Less
        || u256_is_zero(&s)
        || u256_cmp(&s, &P256_N) != core::cmp::Ordering::Less
    {
        return false;
    }

    let mut z = u256_from_be_bytes(digest);
    if u256_cmp(&z, &P256_N) != core::cmp::Ordering::Less {
        z = u256_sub_raw(&z, &P256_N).0;
    }
    let w = u256_inv_mod_prime(&s, &P256_N);
    let u1 = u256_mul_mod(&z, &w, &P256_N);
    let u2 = u256_mul_mod(&r, &w, &P256_N);

    let g = P256Jac::from_affine(P256_GX, P256_GY);
    let q = P256Jac::from_affine(qx, qy);
    let pt = g.scalar_mul(&u1).add(&q.scalar_mul(&u2));
    let Some((px, _)) = pt.to_affine() else {
        return false;
    };
    let v = if u256_cmp(&px, &P256_N) != core::cmp::Ordering::Less {
        u256_sub_raw(&px, &P256_N).0
    } else {
        px
    };
    v == r
}

fn bytes_be_to_u256(mut b: &[u8]) -> Option<U256> {
    while b.first() == Some(&0) && b.len() > 1 {
        b = &b[1..];
    }
    if b.len() > 32 {
        return None;
    }
    let mut padded = [0u8; 32];
    padded[32 - b.len()..].copy_from_slice(b);
    Some(u256_from_be_bytes(&padded))
}

fn parse_ecdsa_der_sig(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut cur = DerCursor::new(der);
    let seq = cur.expect_tag(0x30)?;
    let mut inner = DerCursor::new(seq);
    let r = inner.expect_tag(0x02)?;
    let s = inner.expect_tag(0x02)?;
    Some((r, s))
}

// ---------------------------------------------------------------------------
// Pure-Rust BigUint + RSA (PKCS#1 v1.5 / PSS Sign & Verify + Keygen)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BigUint {
    /// Little-endian 32-bit limbs, normalized (no trailing zero limbs).
    limbs: Vec<u32>,
}

impl BigUint {
    pub fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    pub fn one() -> Self {
        Self { limbs: vec![1] }
    }

    pub fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self::zero()
        } else if v <= u32::MAX as u64 {
            Self {
                limbs: vec![v as u32],
            }
        } else {
            Self {
                limbs: vec![v as u32, (v >> 32) as u32],
            }
        }
    }

    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut s = bytes;
        while s.first() == Some(&0) {
            s = &s[1..];
        }
        if s.is_empty() {
            return Self::zero();
        }
        let mut limbs = Vec::with_capacity((s.len() + 3) / 4);
        let mut i = s.len();
        while i > 0 {
            let start = i.saturating_sub(4);
            let mut v = 0u32;
            for &b in &s[start..i] {
                v = (v << 8) | u32::from(b);
            }
            limbs.push(v);
            i = start;
        }
        let mut out = Self { limbs };
        out.normalize();
        out
    }

    pub fn to_be_bytes(&self) -> Vec<u8> {
        if self.is_zero() {
            return vec![0];
        }
        let mut out = Vec::with_capacity(self.limbs.len() * 4);
        for &l in self.limbs.iter().rev() {
            out.extend_from_slice(&l.to_be_bytes());
        }
        let first_nz = out.iter().position(|&b| b != 0).unwrap_or(out.len() - 1);
        out[first_nz..].to_vec()
    }

    pub fn to_be_bytes_padded(&self, len: usize) -> Vec<u8> {
        let raw = self.to_be_bytes();
        if raw.len() >= len {
            return raw[raw.len() - len..].to_vec();
        }
        let mut out = vec![0u8; len];
        out[len - raw.len()..].copy_from_slice(&raw);
        out
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub fn is_even(&self) -> bool {
        self.limbs.first().map(|&l| (l & 1) == 0).unwrap_or(true)
    }

    pub fn bit_len(&self) -> usize {
        if self.limbs.is_empty() {
            return 0;
        }
        let top = *self.limbs.last().unwrap();
        (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    fn get_bit(&self, idx: usize) -> bool {
        let li = idx / 32;
        let bi = idx % 32;
        if li >= self.limbs.len() {
            false
        } else {
            ((self.limbs[li] >> bi) & 1) != 0
        }
    }

    fn cmp_val(&self, other: &Self) -> core::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for i in (0..self.limbs.len()).rev() {
            if self.limbs[i] != other.limbs[i] {
                return self.limbs[i].cmp(&other.limbs[i]);
            }
        }
        core::cmp::Ordering::Equal
    }

    fn add(&self, other: &Self) -> Self {
        let n = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u64;
        for i in 0..n {
            let a = u64::from(*self.limbs.get(i).unwrap_or(&0));
            let b = u64::from(*other.limbs.get(i).unwrap_or(&0));
            let s = a + b + carry;
            out.push(s as u32);
            carry = s >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        Self { limbs: out }
    }

    fn sub(&self, other: &Self) -> Self {
        debug_assert!(self.cmp_val(other) != core::cmp::Ordering::Less);
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = i64::from(self.limbs[i]);
            let b = i64::from(*other.limbs.get(i).unwrap_or(&0));
            let d = a - b - borrow;
            if d < 0 {
                out.push((d + (1i64 << 32)) as u32);
                borrow = 1;
            } else {
                out.push(d as u32);
                borrow = 0;
            }
        }
        let mut res = Self { limbs: out };
        res.normalize();
        res
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for i in 0..self.limbs.len() {
            let ai = u64::from(self.limbs[i]);
            let mut carry = 0u64;
            for j in 0..other.limbs.len() {
                let v = ai * u64::from(other.limbs[j]) + u64::from(out[i + j]) + carry;
                out[i + j] = v as u32;
                carry = v >> 32;
            }
            out[i + other.limbs.len()] = carry as u32;
        }
        let mut res = Self { limbs: out };
        res.normalize();
        res
    }

    fn shr1(&self) -> Self {
        if self.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len()];
        let mut carry = 0u32;
        for i in (0..self.limbs.len()).rev() {
            let l = self.limbs[i];
            out[i] = (l >> 1) | (carry << 31);
            carry = l & 1;
        }
        let mut res = Self { limbs: out };
        res.normalize();
        res
    }

    fn shl1_add_bit(&mut self, bit: u32) {
        let mut carry = bit & 1;
        for l in &mut self.limbs {
            let next_carry = *l >> 31;
            *l = (*l << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    fn div_rem(&self, d: &Self) -> (Self, Self) {
        assert!(!d.is_zero(), "BigUint division by zero");
        if self.cmp_val(d) == core::cmp::Ordering::Less {
            return (Self::zero(), self.clone());
        }
        let nbits = self.bit_len();
        let mut q = vec![0u32; self.limbs.len()];
        let mut r = Self::zero();
        for i in (0..nbits).rev() {
            r.shl1_add_bit(u32::from(self.get_bit(i)));
            if r.cmp_val(d) != core::cmp::Ordering::Less {
                r = r.sub(d);
                q[i / 32] |= 1u32 << (i % 32);
            }
        }
        let mut quo = Self { limbs: q };
        quo.normalize();
        (quo, r)
    }

    fn rem(&self, m: &Self) -> Self {
        self.div_rem(m).1
    }

    fn rem_u32(&self, d: u32) -> u32 {
        let d64 = u64::from(d);
        let mut r = 0u64;
        for &l in self.limbs.iter().rev() {
            r = ((r << 32) | u64::from(l)) % d64;
        }
        r as u32
    }

    /// Fast Montgomery modular exponentiation (`base^exp mod m` for odd `m`).
    pub fn mod_pow(&self, exp: &Self, m: &Self) -> Self {
        if m.is_zero() || *m == Self::one() {
            return Self::zero();
        }
        if m.is_even() {
            let mut res = Self::one();
            let mut b = self.rem(m);
            for i in 0..exp.bit_len() {
                if exp.get_bit(i) {
                    res = res.mul(&b).rem(m);
                }
                b = b.mul(&b).rem(m);
            }
            return res;
        }
        // Montgomery parameters: R = 2^(32*k), n0_inv = -m[0]^(-1) mod 2^32
        let k = m.limbs.len();
        let m0 = m.limbs[0];
        // Newton-Raphson inverse mod 2^32
        let mut inv = 1u32;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u32.wrapping_sub(m0.wrapping_mul(inv)));
        }
        let n0_inv = inv.wrapping_neg();

        // Compute R^2 mod m
        let mut r2 = Self::one();
        for _ in 0..(k * 64) {
            r2.shl1_add_bit(0);
            if r2.cmp_val(m) != core::cmp::Ordering::Less {
                r2 = r2.sub(m);
            }
        }

        let mont_mul = |a: &Self, b: &Self| -> Self {
            let mut t = vec![0u32; k * 2 + 2];
            for i in 0..k {
                let ai = u64::from(*a.limbs.get(i).unwrap_or(&0));
                let mut carry = 0u64;
                for j in 0..k {
                    let bj = u64::from(*b.limbs.get(j).unwrap_or(&0));
                    let v = u64::from(t[i + j]) + ai * bj + carry;
                    t[i + j] = v as u32;
                    carry = v >> 32;
                }
                let mut c_idx = i + k;
                while carry != 0 {
                    let v = u64::from(t[c_idx]) + carry;
                    t[c_idx] = v as u32;
                    carry = v >> 32;
                    c_idx += 1;
                }
                let u = t[i].wrapping_mul(n0_inv);
                let u64v = u64::from(u);
                let mut mcarry = 0u64;
                for j in 0..k {
                    let mj = u64::from(m.limbs[j]);
                    let v = u64::from(t[i + j]) + u64v * mj + mcarry;
                    t[i + j] = v as u32;
                    mcarry = v >> 32;
                }
                let mut c_idx = i + k;
                while mcarry != 0 {
                    let v = u64::from(t[c_idx]) + mcarry;
                    t[c_idx] = v as u32;
                    mcarry = v >> 32;
                    c_idx += 1;
                }
            }
            let mut res = Self {
                limbs: t[k..k * 2 + 1].to_vec(),
            };
            res.normalize();
            if res.cmp_val(m) != core::cmp::Ordering::Less {
                res = res.sub(m);
            }
            res
        };

        let base_mod = self.rem(m);
        let mut base_m = mont_mul(&base_mod, &r2);
        let mut acc_m = mont_mul(&Self::one(), &r2);
        for i in 0..exp.bit_len() {
            if exp.get_bit(i) {
                acc_m = mont_mul(&acc_m, &base_m);
            }
            base_m = mont_mul(&base_m, &base_m);
        }
        mont_mul(&acc_m, &Self::one())
    }

    fn mod_inv(&self, m: &Self) -> Option<Self> {
        let mut t = Self::zero();
        let mut t_neg = false;
        let mut new_t = Self::one();
        let mut new_t_neg = false;
        let mut r = m.clone();
        let mut new_r = self.rem(m);

        while !new_r.is_zero() {
            let (q, rem) = r.div_rem(&new_r);
            let q_nt = q.mul(&new_t);
            // next_t = t - q * new_t (signed magnitude)
            let (next_t, next_neg) = match (t_neg, new_t_neg) {
                (false, false) => {
                    if t.cmp_val(&q_nt) != core::cmp::Ordering::Less {
                        (t.sub(&q_nt), false)
                    } else {
                        (q_nt.sub(&t), true)
                    }
                }
                (true, true) => {
                    if q_nt.cmp_val(&t) != core::cmp::Ordering::Less {
                        (q_nt.sub(&t), false)
                    } else {
                        (t.sub(&q_nt), true)
                    }
                }
                (false, true) => (t.add(&q_nt), false),
                (true, false) => (t.add(&q_nt), true),
            };
            t = new_t;
            t_neg = new_t_neg;
            new_t = next_t;
            new_t_neg = next_neg;
            r = new_r;
            new_r = rem;
        }
        if r != Self::one() {
            return None;
        }
        if t_neg && !t.is_zero() {
            Some(m.sub(&t.rem(m)))
        } else {
            Some(t.rem(m))
        }
    }
}

const SMALL_PRIMES: &[u32] = &[
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251,
];

fn is_probable_prime(n: &BigUint) -> bool {
    if n.bit_len() < 3 || n.is_even() {
        return false;
    }
    for &p in SMALL_PRIMES {
        if n.rem_u32(p) == 0 {
            return false;
        }
    }
    let one = BigUint::one();
    let n_minus_1 = n.sub(&one);
    let mut d = n_minus_1.clone();
    let mut s = 0usize;
    while d.is_even() {
        d = d.shr1();
        s += 1;
    }
    for &a_u32 in &[2u32, 3, 5, 7, 11, 13, 17, 19] {
        let a = BigUint::from_u64(u64::from(a_u32));
        let mut x = a.mod_pow(&d, n);
        if x == one || x == n_minus_1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = x.mul(&x).rem(n);
            if x == n_minus_1 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

#[derive(Clone, Debug)]
pub struct RsaKeyPair {
    pub n: BigUint,
    pub e: BigUint,
    pub d: BigUint,
    pub p: BigUint,
    pub q: BigUint,
    pub dp: BigUint,
    pub dq: BigUint,
    pub qinv: BigUint,
}

impl RsaKeyPair {
    pub fn modulus_bytes(&self) -> usize {
        (self.n.bit_len() + 7) / 8
    }

    /// Generate an RSA keypair (`bits` = 1024 or 2048) deterministically from `seed`.
    pub fn generate_from_seed(bits: usize, seed: &[u8; 32]) -> Result<Self, String> {
        let bits = if bits >= 2048 { 2048 } else { 1024 };
        let half_bytes = bits / 16;
        let e = BigUint::from_u64(65537);
        let one = BigUint::one();

        let find_prime = |label: &[u8]| -> BigUint {
            let mut raw = vec![0u8; half_bytes];
            let mut ctr = 0u32;
            for chunk in raw.chunks_mut(32) {
                let mut msg = Vec::with_capacity(label.len() + 4);
                msg.extend_from_slice(label);
                msg.extend_from_slice(&ctr.to_le_bytes());
                let h = hmac_sha256(seed, &msg);
                chunk.copy_from_slice(&h[..chunk.len()]);
                ctr += 1;
            }
            raw[0] |= 0xc0; // ensure full bit length and product has full bit length
            *raw.last_mut().unwrap() |= 1; // odd
            let mut cand = BigUint::from_be_bytes(&raw);
            let two = BigUint::from_u64(2);
            loop {
                let pm1 = cand.sub(&one);
                if pm1.rem_u32(65537) != 0 && is_probable_prime(&cand) {
                    return cand;
                }
                cand = cand.add(&two);
            }
        };

        let p = find_prime(b"silicavm-rsa-p");
        let q = find_prime(b"silicavm-rsa-q");
        let n = p.mul(&q);
        let phi = p.sub(&one).mul(&q.sub(&one));
        let d = e
            .mod_inv(&phi)
            .ok_or_else(|| "RSA e not invertible mod phi".to_string())?;
        let dp = d.rem(&p.sub(&one));
        let dq = d.rem(&q.sub(&one));
        let qinv = q
            .mod_inv(&p)
            .ok_or_else(|| "RSA q not invertible mod p".to_string())?;
        Ok(Self {
            n,
            e,
            d,
            p,
            q,
            dp,
            dq,
            qinv,
        })
    }

    /// CRT-accelerated private-key exponentiation `m^d mod n`.
    pub fn raw_private_op(&self, m: &BigUint) -> BigUint {
        if !self.p.is_zero() && !self.q.is_zero() && !self.qinv.is_zero() {
            let m1 = m.rem(&self.p).mod_pow(&self.dp, &self.p);
            let m2 = m.rem(&self.q).mod_pow(&self.dq, &self.q);
            let diff = if m1.cmp_val(&m2) != core::cmp::Ordering::Less {
                m1.sub(&m2).rem(&self.p)
            } else {
                self.p.sub(&m2.sub(&m1).rem(&self.p)).rem(&self.p)
            };
            let h = self.qinv.mul(&diff).rem(&self.p);
            m2.add(&h.mul(&self.q))
        } else {
            m.mod_pow(&self.d, &self.n)
        }
    }

    /// RSASSA-PKCS1-v1_5 signature over a message digest (`digest_alg`: 4=SHA256, 5=SHA384, 6=SHA512, 0=NONE).
    pub fn sign_pkcs1_v15(&self, digest: &[u8], digest_alg: u32) -> Result<Vec<u8>, String> {
        let k = self.modulus_bytes();
        let prefix: &[u8] = match digest_alg {
            4 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            5 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            6 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
            ],
            _ => &[],
        };
        let t_len = prefix.len() + digest.len();
        if k < t_len + 11 {
            return Err("RSA modulus too small for PKCS#1 v1.5 digest".to_string());
        }
        let mut em = Vec::with_capacity(k);
        em.push(0x00);
        em.push(0x01);
        em.resize(k - t_len - 1, 0xff);
        em.push(0x00);
        em.extend_from_slice(prefix);
        em.extend_from_slice(digest);
        let m = BigUint::from_be_bytes(&em);
        let s = self.raw_private_op(&m);
        Ok(s.to_be_bytes_padded(k))
    }

    pub fn verify_pkcs1_v15(&self, digest: &[u8], digest_alg: u32, sig: &[u8]) -> bool {
        let k = self.modulus_bytes();
        if sig.len() != k {
            return false;
        }
        let s = BigUint::from_be_bytes(sig);
        if s.cmp_val(&self.n) != core::cmp::Ordering::Less {
            return false;
        }
        let m = s.mod_pow(&self.e, &self.n).to_be_bytes_padded(k);
        let Ok(expected_sig_em) = (|| -> Result<Vec<u8>, String> {
            let prefix: &[u8] = match digest_alg {
                4 => &[
                    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
                ],
                5 => &[
                    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
                ],
                6 => &[
                    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                    0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
                ],
                _ => &[],
            };
            let t_len = prefix.len() + digest.len();
            if k < t_len + 11 {
                return Err("short".to_string());
            }
            let mut em = Vec::with_capacity(k);
            em.push(0x00);
            em.push(0x01);
            em.resize(k - t_len - 1, 0xff);
            em.push(0x00);
            em.extend_from_slice(prefix);
            em.extend_from_slice(digest);
            Ok(em)
        })() else {
            return false;
        };
        m == expected_sig_em
    }

    /// RSASSA-PSS signature (SHA-256 + MGF1-SHA256, deterministic salt derived from key+digest).
    pub fn sign_pss_sha256(&self, m_hash: &[u8; 32]) -> Result<Vec<u8>, String> {
        let em_bits = self.n.bit_len() - 1;
        let em_len = (em_bits + 7) / 8;
        let h_len = 32usize;
        let s_len = 32usize;
        if em_len < h_len + s_len + 2 {
            return Err("RSA modulus too small for PSS-SHA256".to_string());
        }
        let salt = hmac_sha256(&self.d.to_be_bytes(), m_hash);
        let mut m_prime = Vec::with_capacity(8 + h_len + s_len);
        m_prime.extend_from_slice(&[0u8; 8]);
        m_prime.extend_from_slice(m_hash);
        m_prime.extend_from_slice(&salt);
        let h = sha256(&m_prime);

        let ps_len = em_len - s_len - h_len - 2;
        let mut db = Vec::with_capacity(ps_len + 1 + s_len);
        db.resize(ps_len, 0x00);
        db.push(0x01);
        db.extend_from_slice(&salt);
        let mask = mgf1_sha256(&h, db.len());
        for (b, m) in db.iter_mut().zip(mask.iter()) {
            *b ^= *m;
        }
        let unused_bits = 8 * em_len - em_bits;
        if unused_bits > 0 && unused_bits < 8 {
            db[0] &= 0xffu8 >> unused_bits;
        }
        let mut em = Vec::with_capacity(em_len);
        em.extend_from_slice(&db);
        em.extend_from_slice(&h);
        em.push(0xbc);

        let m = BigUint::from_be_bytes(&em);
        let s = self.raw_private_op(&m);
        Ok(s.to_be_bytes_padded(self.modulus_bytes()))
    }

    pub fn verify_pss_sha256(&self, m_hash: &[u8; 32], sig: &[u8]) -> bool {
        let k = self.modulus_bytes();
        if sig.len() != k {
            return false;
        }
        let s = BigUint::from_be_bytes(sig);
        if s.cmp_val(&self.n) != core::cmp::Ordering::Less {
            return false;
        }
        let em_bits = self.n.bit_len() - 1;
        let em_len = (em_bits + 7) / 8;
        let em = s.mod_pow(&self.e, &self.n).to_be_bytes_padded(em_len);
        let h_len = 32usize;
        if em_len < h_len + 2 || *em.last().unwrap() != 0xbc {
            return false;
        }
        let masked_db = &em[..em_len - h_len - 1];
        let h = &em[em_len - h_len - 1..em_len - 1];
        let mask = mgf1_sha256(h, masked_db.len());
        let mut db: Vec<u8> = masked_db
            .iter()
            .zip(mask.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        let unused_bits = 8 * em_len - em_bits;
        if unused_bits > 0 && unused_bits < 8 {
            db[0] &= 0xffu8 >> unused_bits;
        }
        let Some(pos) = db.iter().position(|&b| b != 0) else {
            return false;
        };
        if db[pos] != 0x01 {
            return false;
        }
        let salt = &db[pos + 1..];
        let mut m_prime = Vec::with_capacity(8 + h_len + salt.len());
        m_prime.extend_from_slice(&[0u8; 8]);
        m_prime.extend_from_slice(m_hash);
        m_prime.extend_from_slice(salt);
        sha256(&m_prime).as_slice() == h
    }

    pub fn to_pkcs1_der(&self) -> Vec<u8> {
        let mut body = Vec::new();
        der_push_uint_u64(&mut body, 0);
        der_push_uint_bytes(&mut body, &self.n.to_be_bytes());
        der_push_uint_bytes(&mut body, &self.e.to_be_bytes());
        der_push_uint_bytes(&mut body, &self.d.to_be_bytes());
        der_push_uint_bytes(&mut body, &self.p.to_be_bytes());
        der_push_uint_bytes(&mut body, &self.q.to_be_bytes());
        der_push_uint_bytes(&mut body, &self.dp.to_be_bytes());
        der_push_uint_bytes(&mut body, &self.dq.to_be_bytes());
        der_push_uint_bytes(&mut body, &self.qinv.to_be_bytes());
        der_wrap(0x30, &body)
    }

    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, String> {
        let mut cur = DerCursor::new(der);
        let seq = cur
            .expect_tag(0x30)
            .ok_or_else(|| "RSA PKCS#1 missing SEQUENCE".to_string())?;
        let mut inner = DerCursor::new(seq);
        let _ver = inner.expect_tag(0x02).ok_or("RSA missing version")?;
        let n = BigUint::from_be_bytes(inner.expect_tag(0x02).ok_or("RSA missing n")?);
        let e = BigUint::from_be_bytes(inner.expect_tag(0x02).ok_or("RSA missing e")?);
        let d = BigUint::from_be_bytes(inner.expect_tag(0x02).ok_or("RSA missing d")?);
        let p = inner
            .expect_tag(0x02)
            .map(BigUint::from_be_bytes)
            .unwrap_or_else(BigUint::zero);
        let q = inner
            .expect_tag(0x02)
            .map(BigUint::from_be_bytes)
            .unwrap_or_else(BigUint::zero);
        let dp = inner
            .expect_tag(0x02)
            .map(BigUint::from_be_bytes)
            .unwrap_or_else(BigUint::zero);
        let dq = inner
            .expect_tag(0x02)
            .map(BigUint::from_be_bytes)
            .unwrap_or_else(BigUint::zero);
        let qinv = inner
            .expect_tag(0x02)
            .map(BigUint::from_be_bytes)
            .unwrap_or_else(BigUint::zero);
        Ok(Self {
            n,
            e,
            d,
            p,
            q,
            dp,
            dq,
            qinv,
        })
    }

    pub fn to_spki_der(&self) -> Vec<u8> {
        let mut rsa_pub = Vec::new();
        der_push_uint_bytes(&mut rsa_pub, &self.n.to_be_bytes());
        der_push_uint_bytes(&mut rsa_pub, &self.e.to_be_bytes());
        let pub_seq = der_wrap(0x30, &rsa_pub);

        let mut alg_id = Vec::new();
        alg_id.extend_from_slice(&der_oid(&[1, 2, 840, 113549, 1, 1, 1])); // rsaEncryption
        alg_id.extend_from_slice(&[0x05, 0x00]); // NULL
        let alg_seq = der_wrap(0x30, &alg_id);

        let mut spki = Vec::new();
        spki.extend_from_slice(&alg_seq);
        spki.extend_from_slice(&der_bit_string(&pub_seq));
        der_wrap(0x30, &spki)
    }
}

fn mgf1_sha256(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 32);
    let mut ctr = 0u32;
    while out.len() < out_len {
        let mut input = Vec::with_capacity(seed.len() + 4);
        input.extend_from_slice(seed);
        input.extend_from_slice(&ctr.to_be_bytes());
        out.extend_from_slice(&sha256(&input));
        ctr += 1;
    }
    out.truncate(out_len);
    out
}

// ---------------------------------------------------------------------------
// Unified Signing / Public Key Types + PEM / DER Parsers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum SigningKey {
    EcP256 {
        priv_bytes: [u8; 32],
        pub_uncompressed: [u8; 65],
    },
    Rsa(Box<RsaKeyPair>),
}

#[derive(Clone, Debug)]
pub enum PublicKey {
    EcP256([u8; 65]),
    Rsa { n: BigUint, e: BigUint },
}

impl SigningKey {
    pub fn ec_p256_from_priv(priv_bytes: [u8; 32]) -> Result<Self, String> {
        let pub_uncompressed = p256_public_from_private(&priv_bytes)
            .ok_or_else(|| "invalid P-256 private scalar".to_string())?;
        Ok(Self::EcP256 {
            priv_bytes,
            pub_uncompressed,
        })
    }

    pub fn public_key(&self) -> PublicKey {
        match self {
            Self::EcP256 {
                pub_uncompressed, ..
            } => PublicKey::EcP256(*pub_uncompressed),
            Self::Rsa(kp) => PublicKey::Rsa {
                n: kp.n.clone(),
                e: kp.e.clone(),
            },
        }
    }

    /// SignatureAlgorithm AlgorithmIdentifier DER for X.509 v3 certificates.
    pub fn x509_sig_alg_der(&self) -> Vec<u8> {
        match self {
            Self::EcP256 { .. } => {
                // ecdsa-with-SHA256 (1.2.840.10045.4.3.2), no NULL parameters per RFC 5758
                der_wrap(0x30, &der_oid(&[1, 2, 840, 10045, 4, 3, 2]))
            }
            Self::Rsa(_) => {
                // sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL
                let mut body = der_oid(&[1, 2, 840, 113549, 1, 1, 11]);
                body.extend_from_slice(&[0x05, 0x00]);
                der_wrap(0x30, &body)
            }
        }
    }

    /// Sign an X.509 `TBSCertificate` DER byte slice using SHA-256.
    pub fn sign_x509_tbs(&self, tbs_der: &[u8]) -> Result<Vec<u8>, String> {
        let digest = sha256(tbs_der);
        match self {
            Self::EcP256 { priv_bytes, .. } => p256_ecdsa_sign_digest(priv_bytes, &digest)
                .ok_or_else(|| "P-256 X.509 signature failed".to_string()),
            Self::Rsa(kp) => kp.sign_pkcs1_v15(&digest, 4),
        }
    }
}

impl PublicKey {
    pub fn to_spki_der(&self) -> Vec<u8> {
        match self {
            Self::EcP256(pub_uncompressed) => {
                let mut alg = Vec::new();
                alg.extend_from_slice(&der_oid(&[1, 2, 840, 10045, 2, 1])); // id-ecPublicKey
                alg.extend_from_slice(&der_oid(&[1, 2, 840, 10045, 3, 1, 7])); // secp256r1
                let mut body = der_wrap(0x30, &alg);
                body.extend_from_slice(&der_bit_string(pub_uncompressed));
                der_wrap(0x30, &body)
            }
            Self::Rsa { n, e } => {
                let mut rsa_pub = Vec::new();
                der_push_uint_bytes(&mut rsa_pub, &n.to_be_bytes());
                der_push_uint_bytes(&mut rsa_pub, &e.to_be_bytes());
                let pub_seq = der_wrap(0x30, &rsa_pub);
                let mut alg = der_oid(&[1, 2, 840, 113549, 1, 1, 1]);
                alg.extend_from_slice(&[0x05, 0x00]);
                let mut body = der_wrap(0x30, &alg);
                body.extend_from_slice(&der_bit_string(&pub_seq));
                der_wrap(0x30, &body)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Base64 + ASN.1 DER Reader & Writer
// ---------------------------------------------------------------------------

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 64,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return Err(format!("invalid base64 byte {b:#x}")),
        };
        vals.push(v);
    }
    if vals.len() % 4 != 0 {
        return Err("unaligned base64 length".to_string());
    }
    let mut out = Vec::with_capacity((vals.len() / 4) * 3);
    for chunk in vals.chunks_exact(4) {
        let a = chunk[0];
        let b = chunk[1];
        let c = chunk[2];
        let d = chunk[3];
        if a == 64 || b == 64 {
            return Err("invalid base64 padding".to_string());
        }
        out.push((a << 2) | (b >> 4));
        if c != 64 {
            out.push((b << 4) | (c >> 2));
            if d != 64 {
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

pub fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let mut body = String::new();
    for line in pem.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("-----") {
            continue;
        }
        body.push_str(t);
    }
    if body.is_empty() {
        return Err("empty PEM block".to_string());
    }
    base64_decode(&body)
}

pub struct DerCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerCursor<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub fn next_tlv(&mut self) -> Option<(u8, &'a [u8], &'a [u8])> {
        let start = self.pos;
        let tag = *self.buf.get(self.pos)?;
        self.pos += 1;
        // Skip multi-byte tag if tag low 5 bits == 0x1f
        if (tag & 0x1f) == 0x1f {
            while let Some(&b) = self.buf.get(self.pos) {
                self.pos += 1;
                if (b & 0x80) == 0 {
                    break;
                }
            }
        }
        let len_b = *self.buf.get(self.pos)?;
        self.pos += 1;
        let len = if (len_b & 0x80) == 0 {
            usize::from(len_b)
        } else {
            let nbytes = usize::from(len_b & 0x7f);
            if nbytes == 0 || nbytes > 4 || self.pos + nbytes > self.buf.len() {
                return None;
            }
            let mut l = 0usize;
            for _ in 0..nbytes {
                l = (l << 8) | usize::from(self.buf[self.pos]);
                self.pos += 1;
            }
            l
        };
        if self.pos + len > self.buf.len() {
            return None;
        }
        let val = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        let full = &self.buf[start..self.pos];
        Some((tag, val, full))
    }

    pub fn expect_tag(&mut self, expected: u8) -> Option<&'a [u8]> {
        let (tag, val, _) = self.next_tlv()?;
        if tag == expected {
            Some(val)
        } else {
            None
        }
    }
}

/// Parse an EC P-256 or RSA private key from PEM (SEC1, PKCS#1, or PKCS#8).
pub fn parse_pem_private_key(pem: &str) -> Result<SigningKey, String> {
    let der = pem_to_der(pem)?;
    parse_der_private_key(&der)
}

/// Parse an EC P-256 or RSA private key from DER (SEC1, PKCS#1, or PKCS#8).
pub fn parse_der_private_key(der: &[u8]) -> Result<SigningKey, String> {
    let mut cur = DerCursor::new(der);
    let seq = cur
        .expect_tag(0x30)
        .ok_or_else(|| "private key DER missing outer SEQUENCE".to_string())?;
    let mut inner = DerCursor::new(seq);
    let _ver = inner
        .expect_tag(0x02)
        .ok_or_else(|| "private key missing version INTEGER".to_string())?;
    let (tag2, val2, _) = inner
        .next_tlv()
        .ok_or_else(|| "private key truncated after version".to_string())?;

    if tag2 == 0x04 {
        // SEC1 ECPrivateKey: version(1), privateKey(OCTET STRING)
        return ec_priv_from_slice(val2);
    }
    if tag2 == 0x02 {
        // PKCS#1 RSAPrivateKey: version(0), n(INTEGER), e, d, p, q, dp, dq, qinv
        return Ok(SigningKey::Rsa(Box::new(RsaKeyPair::from_pkcs1_der(der)?)));
    }
    if tag2 == 0x30 {
        // PKCS#8 PrivateKeyInfo: version(0), algId(SEQUENCE), privateKey(OCTET STRING)
        let mut alg_cur = DerCursor::new(val2);
        let oid = alg_cur
            .expect_tag(0x06)
            .ok_or_else(|| "PKCS#8 missing algorithm OID".to_string())?;
        let priv_oct = inner
            .expect_tag(0x04)
            .ok_or_else(|| "PKCS#8 missing privateKey OCTET STRING".to_string())?;
        // 1.2.840.10045.2.1 (id-ecPublicKey) = 2a 86 48 ce 3d 02 01
        if oid == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] {
            let mut ec_cur = DerCursor::new(priv_oct);
            let ec_seq = ec_cur
                .expect_tag(0x30)
                .ok_or_else(|| "PKCS#8 EC inner missing SEQUENCE".to_string())?;
            let mut ec_in = DerCursor::new(ec_seq);
            let _ec_ver = ec_in.expect_tag(0x02).ok_or("PKCS#8 EC missing ver")?;
            let d_bytes = ec_in.expect_tag(0x04).ok_or("PKCS#8 EC missing d")?;
            return ec_priv_from_slice(d_bytes);
        }
        // 1.2.840.113549.1.1.1 (rsaEncryption) = 2a 86 48 86 f7 0d 01 01 01
        if oid == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] {
            return Ok(SigningKey::Rsa(Box::new(RsaKeyPair::from_pkcs1_der(
                priv_oct,
            )?)));
        }
        return Err("unsupported PKCS#8 algorithm OID".to_string());
    }
    Err(format!("unrecognized private key DER tag {tag2:#x}"))
}

fn ec_priv_from_slice(mut raw: &[u8]) -> Result<SigningKey, String> {
    while raw.len() > 32 && raw[0] == 0 {
        raw = &raw[1..];
    }
    if raw.len() > 32 {
        return Err(format!("EC private key too long ({} bytes)", raw.len()));
    }
    let mut scalar = [0u8; 32];
    scalar[32 - raw.len()..].copy_from_slice(raw);
    SigningKey::ec_p256_from_priv(scalar)
}

/// Extract the exact raw DER bytes of the `subject` Name field from an X.509 certificate.
/// Used to copy a keybox intermediate CA's Subject DN verbatim into our leaf cert's Issuer DN.
pub fn extract_x509_subject_der(cert_der: &[u8]) -> Result<Vec<u8>, String> {
    let mut cur = DerCursor::new(cert_der);
    let cert_seq = cur
        .expect_tag(0x30)
        .ok_or_else(|| "X.509 missing outer SEQUENCE".to_string())?;
    let mut c_in = DerCursor::new(cert_seq);
    let tbs = c_in
        .expect_tag(0x30)
        .ok_or_else(|| "X.509 missing TBSCertificate SEQUENCE".to_string())?;
    let mut t = DerCursor::new(tbs);
    let (first_tag, _, _) = t.next_tlv().ok_or("X.509 TBS empty")?;
    if first_tag == 0xa0 {
        // Explicit [0] version present -> next is serialNumber
        t.next_tlv().ok_or("X.509 missing serial")?;
    }
    // signature AlgorithmIdentifier
    t.next_tlv().ok_or("X.509 missing signature alg")?;
    // issuer Name
    t.next_tlv().ok_or("X.509 missing issuer")?;
    // validity Validity
    t.next_tlv().ok_or("X.509 missing validity")?;
    // subject Name
    let (subj_tag, _, subj_full) = t.next_tlv().ok_or("X.509 missing subject")?;
    if subj_tag != 0x30 {
        return Err("X.509 subject is not SEQUENCE".to_string());
    }
    Ok(subj_full.to_vec())
}

/// Extract the exact raw DER bytes of `subjectPublicKeyInfo` from an X.509 certificate.
pub fn extract_x509_spki_der(cert_der: &[u8]) -> Result<Vec<u8>, String> {
    let mut cur = DerCursor::new(cert_der);
    let cert_seq = cur
        .expect_tag(0x30)
        .ok_or_else(|| "X.509 missing outer SEQUENCE".to_string())?;
    let mut c_in = DerCursor::new(cert_seq);
    let tbs = c_in
        .expect_tag(0x30)
        .ok_or_else(|| "X.509 missing TBSCertificate SEQUENCE".to_string())?;
    let mut t = DerCursor::new(tbs);
    let (first_tag, _, _) = t.next_tlv().ok_or("X.509 TBS empty")?;
    if first_tag == 0xa0 {
        // Explicit [0] version present -> next is serialNumber
        t.next_tlv().ok_or("X.509 missing serial")?;
    }
    // signature AlgorithmIdentifier
    t.next_tlv().ok_or("X.509 missing signature alg")?;
    // issuer Name
    t.next_tlv().ok_or("X.509 missing issuer")?;
    // validity Validity
    t.next_tlv().ok_or("X.509 missing validity")?;
    // subject Name
    t.next_tlv().ok_or("X.509 missing subject")?;
    // subjectPublicKeyInfo SEQUENCE
    let (spki_tag, _, spki_full) = t.next_tlv().ok_or("X.509 missing SPKI")?;
    if spki_tag != 0x30 {
        return Err("X.509 SPKI is not SEQUENCE".to_string());
    }
    Ok(spki_full.to_vec())
}

// ---------------------------------------------------------------------------
// ASN.1 DER Encoding Helpers
// ---------------------------------------------------------------------------

pub fn der_push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

pub fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    der_push_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

/// Encode a context-specific EXPLICIT tag `[tag_num]`, using short form for `0..=30`
/// and standard ASN.1 base-128 long form (`0xbf ...`) for `>= 31`.
pub fn der_explicit_ctx(tag_num: u32, inner_der: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(inner_der.len() + 8);
    if tag_num < 31 {
        out.push(0xa0 | (tag_num as u8));
    } else {
        out.push(0xbf);
        let mut parts = Vec::new();
        let mut v = tag_num;
        parts.push((v & 0x7f) as u8);
        v >>= 7;
        while v > 0 {
            parts.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        for &b in parts.iter().rev() {
            out.push(b);
        }
    }
    der_push_len(&mut out, inner_der.len());
    out.extend_from_slice(inner_der);
    out
}

pub fn der_push_uint_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut s = bytes;
    while s.len() > 1 && s[0] == 0 {
        s = &s[1..];
    }
    let need_pad = s.is_empty() || (s[0] & 0x80) != 0;
    out.push(0x02);
    der_push_len(out, s.len() + usize::from(need_pad));
    if need_pad {
        out.push(0x00);
    }
    out.extend_from_slice(s);
}

pub fn der_uint_u64(v: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    der_push_uint_u64(&mut out, v);
    out
}

pub fn der_push_uint_u64(out: &mut Vec<u8>, v: u64) {
    let b = v.to_be_bytes();
    der_push_uint_bytes(out, &b);
}

pub fn der_enumerated(v: u64) -> Vec<u8> {
    let mut b = der_uint_u64(v);
    b[0] = 0x0a;
    b
}

pub fn der_bool(v: bool) -> Vec<u8> {
    vec![0x01, 0x01, if v { 0xff } else { 0x00 }]
}

pub fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_wrap(0x04, bytes)
}

pub fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(bytes);
    der_wrap(0x03, &body)
}

/// Canonical DER BIT STRING for a single-byte named bit list (e.g. X.509 KeyUsage),
/// setting `unused_bits = byte.trailing_zeros()` per X.690 §11.2.2.
pub fn der_named_bit_string_u8(byte: u8) -> Vec<u8> {
    if byte == 0 {
        return vec![0x03, 0x01, 0x00];
    }
    let unused = byte.trailing_zeros() as u8;
    vec![0x03, 0x02, unused, byte]
}

pub fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    if arcs.len() >= 2 {
        body.push((arcs[0] * 40 + arcs[1]) as u8);
        for &arc in &arcs[2..] {
            if arc < 128 {
                body.push(arc as u8);
            } else {
                let mut parts = Vec::new();
                let mut v = arc;
                parts.push((v & 0x7f) as u8);
                v >>= 7;
                while v > 0 {
                    parts.push(((v & 0x7f) as u8) | 0x80);
                    v >>= 7;
                }
                for &b in parts.iter().rev() {
                    body.push(b);
                }
            }
        }
    }
    der_wrap(0x06, &body)
}

pub fn der_set_of_u64(vals: &[u64]) -> Vec<u8> {
    let mut encoded: Vec<Vec<u8>> = vals.iter().map(|&v| der_uint_u64(v)).collect();
    encoded.sort();
    encoded.dedup();
    let mut body = Vec::new();
    for item in encoded {
        body.extend_from_slice(&item);
    }
    der_wrap(0x31, &body)
}

pub fn der_cn_dn(cn: &str) -> Vec<u8> {
    // SEQUENCE { SET { SEQUENCE { OID(2.5.4.3), UTF8String(cn) } } }
    let mut atv = der_oid(&[2, 5, 4, 3]);
    atv.extend_from_slice(&der_wrap(0x0c, cn.as_bytes()));
    let rdn = der_wrap(0x31, &der_wrap(0x30, &atv));
    der_wrap(0x30, &rdn)
}

fn der_time(utc_or_gen: &str) -> Vec<u8> {
    // 13 bytes "YYMMDDHHMMSSZ" -> UTCTime (0x17); 15 bytes "YYYYMMDDHHMMSSZ" -> GeneralizedTime (0x18)
    if utc_or_gen.len() == 13 {
        der_wrap(0x17, utc_or_gen.as_bytes())
    } else {
        der_wrap(0x18, utc_or_gen.as_bytes())
    }
}

// ---------------------------------------------------------------------------
// KeyMint v3 Android Key Attestation Extension (OID 1.3.6.1.4.1.11129.2.1.17)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct AttestationExtensionParams {
    /// 300 for KeyMint v3.
    pub attestation_version: u32,
    /// 1 = TrustedEnvironment, 2 = StrongBox.
    pub security_level: u32,
    pub challenge: Vec<u8>,
    pub unique_id: Vec<u8>,
    pub purposes: Vec<u64>,
    pub algorithm: u32,
    pub key_size: u32,
    pub digests: Vec<u64>,
    pub paddings: Vec<u64>,
    pub ec_curve: Option<u32>,
    pub rsa_pub_exp: Option<u64>,
    pub no_auth_required: bool,
    pub creation_datetime_ms: Option<u64>,
    pub origin: u32,
    pub verified_boot_key: [u8; 32],
    pub device_locked: bool,
    pub verified_boot_state: u32, // 0 = Verified (Green)
    pub verified_boot_hash: [u8; 32],
    pub os_version: u32,
    pub os_patchlevel: u32,
    pub vendor_patchlevel: u32,
    pub boot_patchlevel: u32,
    pub attestation_app_id: Option<Vec<u8>>,
    pub attestation_id_brand: Option<Vec<u8>>,
    pub attestation_id_device: Option<Vec<u8>>,
    pub attestation_id_product: Option<Vec<u8>>,
    pub attestation_id_serial: Option<Vec<u8>>,
    pub attestation_id_imei: Option<Vec<u8>>,
    pub attestation_id_manufacturer: Option<Vec<u8>>,
    pub attestation_id_model: Option<Vec<u8>>,
}

/// Encode KeyMint v3 `KeyDescription` ASN.1 DER (inner value of OID `1.3.6.1.4.1.11129.2.1.17`).
pub fn build_key_attestation_description_der(p: &AttestationExtensionParams) -> Vec<u8> {
    // softwareEnforced AuthorizationList
    let mut sw = Vec::new();
    if let Some(dt) = p.creation_datetime_ms {
        sw.extend_from_slice(&der_explicit_ctx(701, &der_uint_u64(dt)));
    }
    if let Some(ref app_id) = p.attestation_app_id {
        sw.extend_from_slice(&der_explicit_ctx(709, &der_octet_string(app_id)));
    }
    let sw_seq = der_wrap(0x30, &sw);

    // hardwareEnforced AuthorizationList (strictly ascending ASN.1 context tag order!)
    let mut hw = Vec::new();
    if !p.purposes.is_empty() {
        hw.extend_from_slice(&der_explicit_ctx(1, &der_set_of_u64(&p.purposes)));
    }
    hw.extend_from_slice(&der_explicit_ctx(2, &der_uint_u64(u64::from(p.algorithm))));
    hw.extend_from_slice(&der_explicit_ctx(3, &der_uint_u64(u64::from(p.key_size))));
    if !p.digests.is_empty() {
        hw.extend_from_slice(&der_explicit_ctx(5, &der_set_of_u64(&p.digests)));
    }
    if !p.paddings.is_empty() {
        hw.extend_from_slice(&der_explicit_ctx(6, &der_set_of_u64(&p.paddings)));
    }
    if let Some(curve) = p.ec_curve {
        hw.extend_from_slice(&der_explicit_ctx(10, &der_uint_u64(u64::from(curve))));
    }
    if let Some(exp) = p.rsa_pub_exp {
        hw.extend_from_slice(&der_explicit_ctx(200, &der_uint_u64(exp)));
    }
    if p.no_auth_required {
        hw.extend_from_slice(&der_explicit_ctx(503, &der_null()));
    }
    hw.extend_from_slice(&der_explicit_ctx(702, &der_uint_u64(u64::from(p.origin))));

    // RootOfTrust [704]
    let mut rot = Vec::new();
    rot.extend_from_slice(&der_octet_string(&p.verified_boot_key));
    rot.extend_from_slice(&der_bool(p.device_locked));
    rot.extend_from_slice(&der_enumerated(u64::from(p.verified_boot_state)));
    rot.extend_from_slice(&der_octet_string(&p.verified_boot_hash));
    hw.extend_from_slice(&der_explicit_ctx(704, &der_wrap(0x30, &rot)));

    hw.extend_from_slice(&der_explicit_ctx(705, &der_uint_u64(u64::from(p.os_version))));
    hw.extend_from_slice(&der_explicit_ctx(
        706,
        &der_uint_u64(u64::from(p.os_patchlevel)),
    ));

    if let Some(ref v) = p.attestation_id_brand {
        hw.extend_from_slice(&der_explicit_ctx(710, &der_octet_string(v)));
    }
    if let Some(ref v) = p.attestation_id_device {
        hw.extend_from_slice(&der_explicit_ctx(711, &der_octet_string(v)));
    }
    if let Some(ref v) = p.attestation_id_product {
        hw.extend_from_slice(&der_explicit_ctx(712, &der_octet_string(v)));
    }
    if let Some(ref v) = p.attestation_id_serial {
        hw.extend_from_slice(&der_explicit_ctx(713, &der_octet_string(v)));
    }
    if let Some(ref v) = p.attestation_id_imei {
        hw.extend_from_slice(&der_explicit_ctx(714, &der_octet_string(v)));
    }
    if let Some(ref v) = p.attestation_id_manufacturer {
        hw.extend_from_slice(&der_explicit_ctx(716, &der_octet_string(v)));
    }
    if let Some(ref v) = p.attestation_id_model {
        hw.extend_from_slice(&der_explicit_ctx(717, &der_octet_string(v)));
    }
    if p.vendor_patchlevel != 0 {
        hw.extend_from_slice(&der_explicit_ctx(
            718,
            &der_uint_u64(u64::from(p.vendor_patchlevel)),
        ));
    }
    if p.boot_patchlevel != 0 {
        hw.extend_from_slice(&der_explicit_ctx(
            719,
            &der_uint_u64(u64::from(p.boot_patchlevel)),
        ));
    }
    let hw_seq = der_wrap(0x30, &hw);

    let mut desc = Vec::new();
    desc.extend_from_slice(&der_uint_u64(u64::from(p.attestation_version)));
    desc.extend_from_slice(&der_enumerated(u64::from(p.security_level)));
    desc.extend_from_slice(&der_uint_u64(u64::from(p.attestation_version)));
    desc.extend_from_slice(&der_enumerated(u64::from(p.security_level)));
    desc.extend_from_slice(&der_octet_string(&p.challenge));
    desc.extend_from_slice(&der_octet_string(&p.unique_id));
    desc.extend_from_slice(&sw_seq);
    desc.extend_from_slice(&hw_seq);
    der_wrap(0x30, &desc)
}

/// Build and sign a standards-compliant X.509 v3 DER certificate.
#[allow(clippy::too_many_arguments)]
pub fn build_x509_v3_cert(
    subject_pub: &PublicKey,
    signer: &SigningKey,
    issuer_dn_der: &[u8],
    subject_dn_der: &[u8],
    serial_bytes: &[u8],
    not_before: &str,
    not_after: &str,
    key_usage_byte: u8,
    is_ca: bool,
    attestation_desc_der: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let sig_alg = signer.x509_sig_alg_der();

    let mut tbs = Vec::with_capacity(512);
    // version [0] EXPLICIT INTEGER 2 (v3)
    tbs.extend_from_slice(&der_explicit_ctx(0, &der_uint_u64(2)));
    // serialNumber
    der_push_uint_bytes(&mut tbs, serial_bytes);
    // signature AlgorithmIdentifier
    tbs.extend_from_slice(&sig_alg);
    // issuer Name
    tbs.extend_from_slice(issuer_dn_der);
    // validity
    let mut val_body = der_time(not_before);
    val_body.extend_from_slice(&der_time(not_after));
    tbs.extend_from_slice(&der_wrap(0x30, &val_body));
    // subject Name
    tbs.extend_from_slice(subject_dn_der);
    // subjectPublicKeyInfo
    tbs.extend_from_slice(&subject_pub.to_spki_der());

    // extensions [3] EXPLICIT SEQUENCE OF Extension
    let mut exts = Vec::new();
    if is_ca {
        // basicConstraints (2.5.29.19), critical=true, SEQUENCE { BOOLEAN TRUE }
        let bc_val = der_wrap(0x30, &der_bool(true));
        let mut ext = der_oid(&[2, 5, 29, 19]);
        ext.extend_from_slice(&der_bool(true));
        ext.extend_from_slice(&der_octet_string(&bc_val));
        exts.extend_from_slice(&der_wrap(0x30, &ext));
    }
    // keyUsage (2.5.29.15), critical=true (canonical DER named BIT STRING)
    {
        let ku_bits = der_named_bit_string_u8(key_usage_byte);
        let mut ext = der_oid(&[2, 5, 29, 15]);
        ext.extend_from_slice(&der_bool(true));
        ext.extend_from_slice(&der_octet_string(&ku_bits));
        exts.extend_from_slice(&der_wrap(0x30, &ext));
    }
    // Android Key Attestation Extension (1.3.6.1.4.1.11129.2.1.17), critical=false
    if let Some(desc) = attestation_desc_der {
        let mut ext = der_oid(&[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17]);
        ext.extend_from_slice(&der_octet_string(desc));
        exts.extend_from_slice(&der_wrap(0x30, &ext));
    }
    let exts_seq = der_wrap(0x30, &exts);
    tbs.extend_from_slice(&der_explicit_ctx(3, &exts_seq));

    let tbs_der = der_wrap(0x30, &tbs);
    let sig_bytes = signer.sign_x509_tbs(&tbs_der)?;

    let mut cert = Vec::with_capacity(tbs_der.len() + sig_alg.len() + sig_bytes.len() + 16);
    cert.extend_from_slice(&tbs_der);
    cert.extend_from_slice(&sig_alg);
    cert.extend_from_slice(&der_bit_string(&sig_bytes));
    Ok(der_wrap(0x30, &cert))
}

/// Build a deterministic self-signed P-256 TEE Attestation CA (fallback when no external
/// `keybox.xml` is loaded, ensuring every attested key has a cryptographically valid chain).
pub fn build_fallback_ec_ca(seed: &[u8; 32]) -> Result<(SigningKey, Vec<u8>, Vec<u8>), String> {
    let priv_raw = hkdf_sha256_32(b"silicavm-keymint-ca-v1", seed, b"ecdsa-p256-ca");
    let scalar = p256_scalar_from_seed(&priv_raw);
    let signer = SigningKey::ec_p256_from_priv(scalar)?;
    let dn = der_cn_dn("Android Keystore Software Attestation Root");
    let cert = build_x509_v3_cert(
        &signer.public_key(),
        &signer,
        &dn,
        &dn,
        &[0x01],
        "240101000000Z",
        "491231235959Z",
        0x06, // keyCertSign | cRLSign
        true,
        None,
    )?;
    Ok((signer, cert, dn))
}

/// Build a deterministic self-signed RSA-2048 TEE Attestation CA (fallback for RSA attestation
/// when no external RSA `keybox.xml` is loaded).
pub fn build_fallback_rsa_ca(seed: &[u8; 32]) -> Result<(SigningKey, Vec<u8>, Vec<u8>), String> {
    let rsa_seed = hkdf_sha256_32(b"silicavm-keymint-ca-v1", seed, b"rsa-2048-ca");
    let kp = RsaKeyPair::generate_from_seed(2048, &rsa_seed)?;
    let signer = SigningKey::Rsa(Box::new(kp));
    let dn = der_cn_dn("Android Keystore Software Attestation RSA Root");
    let cert = build_x509_v3_cert(
        &signer.public_key(),
        &signer,
        &dn,
        &dn,
        &[0x02],
        "240101000000Z",
        "491231235959Z",
        0x06,
        true,
        None,
    )?;
    Ok((signer, cert, dn))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p256_rfc6979_known_test_vector() {
        // RFC 6979 Appendix A.2.5 (ECDSA, 256 Bits, P-256, SHA-256, msg = "sample")
        let priv_hex = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
        let mut priv_bytes = [0u8; 32];
        for i in 0..32 {
            priv_bytes[i] = u8::from_str_radix(&priv_hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        let pub_key = p256_public_from_private(&priv_bytes).unwrap();
        // Expected Qx = 60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6
        assert_eq!(pub_key[0], 0x04);
        assert_eq!(
            &pub_key[1..5],
            &[0x60, 0xfe, 0xd4, 0xba],
            "RFC 6979 P-256 Qx mismatch"
        );
        // Expected Qy = 7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299
        assert_eq!(
            &pub_key[33..37],
            &[0x79, 0x03, 0xfe, 0x10],
            "RFC 6979 P-256 Qy mismatch"
        );

        let digest = sha256(b"sample");
        let sig_der = p256_ecdsa_sign_digest(&priv_bytes, &digest).unwrap();
        let (r, s) = parse_ecdsa_der_sig(&sig_der).unwrap();
        let r_u = u256_to_be_bytes(&bytes_be_to_u256(r).unwrap());
        let s_u = u256_to_be_bytes(&bytes_be_to_u256(s).unwrap());
        // RFC 6979 expected:
        // r = efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716
        // s = f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8
        assert_eq!(&r_u[0..4], &[0xef, 0xd4, 0x8b, 0x2a]);
        assert_eq!(&r_u[28..32], &[0x4e, 0xaf, 0x37, 0x16]);
        assert_eq!(&s_u[0..4], &[0xf7, 0xcb, 0x1c, 0x94]);
        assert_eq!(&s_u[28..32], &[0x84, 0x3a, 0xcd, 0xa8]);

        assert!(p256_ecdsa_verify_digest(&pub_key, &digest, &sig_der));
        let mut bad_digest = digest;
        bad_digest[0] ^= 1;
        assert!(!p256_ecdsa_verify_digest(&pub_key, &bad_digest, &sig_der));
    }

    #[test]
    fn rsa_1024_keygen_sign_verify_pkcs1_and_pss_and_pkcs1_der_roundtrip() {
        let seed = [0x42u8; 32];
        let kp = RsaKeyPair::generate_from_seed(1024, &seed).unwrap();
        assert_eq!(kp.modulus_bytes(), 128);
        let msg_hash = sha256(b"silicavm-rsa-test-message");

        let sig15 = kp.sign_pkcs1_v15(&msg_hash, 4).unwrap();
        assert!(kp.verify_pkcs1_v15(&msg_hash, 4, &sig15));
        let mut bad = msg_hash;
        bad[3] ^= 0xff;
        assert!(!kp.verify_pkcs1_v15(&bad, 4, &sig15));

        let sig_pss = kp.sign_pss_sha256(&msg_hash).unwrap();
        assert!(kp.verify_pss_sha256(&msg_hash, &sig_pss));
        assert!(!kp.verify_pss_sha256(&bad, &sig_pss));

        let der = kp.to_pkcs1_der();
        let kp2 = RsaKeyPair::from_pkcs1_der(&der).unwrap();
        assert_eq!(kp2.n, kp.n);
        assert_eq!(kp2.d, kp.d);
        assert!(kp2.verify_pkcs1_v15(&msg_hash, 4, &sig15));
    }

    #[test]
    fn x509_v3_attestation_cert_chain_and_subject_extraction() {
        let ca_seed = [0x77u8; 32];
        let (ca_key, ca_cert, ca_dn) = build_fallback_ec_ca(&ca_seed).unwrap();
        let extracted_dn = extract_x509_subject_der(&ca_cert).unwrap();
        assert_eq!(extracted_dn, ca_dn);

        let leaf_priv = p256_scalar_from_seed(&[0x19u8; 32]);
        let leaf_key = SigningKey::ec_p256_from_priv(leaf_priv).unwrap();
        let att_desc = build_key_attestation_description_der(&AttestationExtensionParams {
            attestation_version: 300,
            security_level: 1,
            challenge: b"play-integrity-nonce-12345".to_vec(),
            unique_id: Vec::new(),
            purposes: vec![2, 3],
            algorithm: 3,
            key_size: 256,
            digests: vec![4],
            paddings: Vec::new(),
            ec_curve: Some(1),
            rsa_pub_exp: None,
            no_auth_required: true,
            creation_datetime_ms: Some(1_760_000_000_000),
            origin: 0,
            verified_boot_key: [0xaa; 32],
            device_locked: true,
            verified_boot_state: 0,
            verified_boot_hash: [0xbb; 32],
            os_version: 170000,
            os_patchlevel: 202611,
            vendor_patchlevel: 20261105,
            boot_patchlevel: 20261105,
            attestation_app_id: Some(b"com.google.android.gms".to_vec()),
            attestation_id_brand: None,
            attestation_id_device: None,
            attestation_id_product: None,
            attestation_id_serial: None,
            attestation_id_imei: None,
            attestation_id_manufacturer: None,
            attestation_id_model: None,
        });
        let leaf_cert = build_x509_v3_cert(
            &leaf_key.public_key(),
            &ca_key,
            &extracted_dn,
            &der_cn_dn("Android Keystore Key"),
            &[0x01],
            "260101000000Z",
            "460101000000Z",
            0x80,
            false,
            Some(&att_desc),
        )
        .unwrap();
        // Verify OID 1.3.6.1.4.1.11129.2.1.17 bytes appear inside leaf_cert
        let oid_bytes = der_oid(&[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17]);
        assert!(leaf_cert
            .windows(oid_bytes.len())
            .any(|w| w == oid_bytes.as_slice()));
        // Verify leaf signature using CA public key
        let mut cur = DerCursor::new(&leaf_cert);
        let seq = cur.expect_tag(0x30).unwrap();
        let mut inner = DerCursor::new(seq);
        let (_, _, tbs_full) = inner.next_tlv().unwrap();
        let _sig_alg = inner.next_tlv().unwrap();
        let sig_bits = inner.expect_tag(0x03).unwrap();
        assert_eq!(sig_bits[0], 0x00);
        let PublicKey::EcP256(ca_pub) = ca_key.public_key() else {
            panic!("expected EC CA");
        };
        assert!(p256_ecdsa_verify_digest(
            &ca_pub,
            &sha256(tbs_full),
            &sig_bits[1..]
        ));
    }
}
