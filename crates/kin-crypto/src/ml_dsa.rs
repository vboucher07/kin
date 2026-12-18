//! ML-DSA-44 and ML-DSA-65 post-quantum digital signatures (FIPS 204).
//!
//! Used for post-quantum announces, area certificates, and DHT records (`docs/milestone-5.5.md`
//! §2.7). Built strictly on [`crate::sha3`] (`SHAKE128` and `SHAKE256`) with zero runtime
//! dependencies, no heap allocation, and no `unsafe` code.
//!
//! # Parameter sets
//!
//! - [`dsa44`] (`ML-DSA-44`, NIST security category 2):
//!   public key 1 312 B, secret key 2 560 B, signature 2 420 B.
//! - [`dsa65`] (`ML-DSA-65`, NIST security category 3):
//!   public key 1 952 B, secret key 4 032 B, signature 3 309 B.
//!
//! # Stack footprint on microcontrollers
//!
//! The public matrix `Â` (`k × l` polynomials, up to 30 KiB) is never materialized: every
//! entry `Â[i][j]` is expanded on the fly during matrix-vector products, and verification
//! streams `w1Encode(w1')` directly into `SHAKE256` row by row. Both `verify` and `keygen`
//! build cleanly for `thumbv6m-none-eabi` (Cortex-M0+) and `thumbv7em-none-eabihf`.
//!
//! # Side channels
//!
//! All modular arithmetic, Montgomery reductions, `Power2Round`, `Decompose`, `HighBits`,
//! `LowBits`, `MakeHint`, `UseHint`, norm checks, and comparisons are branch-free and
//! division-free. Secret keys and intermediate secret polynomials are wiped on drop.

use crate::sha3::{Shake128, Shake256};
use crate::util::{ct_eq, zeroize};

/// Prime modulus `q = 2^23 - 2^13 + 1`.
const Q: i32 = 8_380_417;
/// `q^{-1} mod 2^32`, for Montgomery reduction.
const QINV: i32 = 58_728_449;
/// Inverse NTT final scaling factor `256^{-1} * 2^64 mod q`.
const INV_NTT_F: i32 = 41_978;
/// Dropped bits `d` in `Power2Round`.
const D: u32 = 13;
/// Number of coefficients per polynomial.
const N: usize = 256;

/// Seed length for deterministic key generation (`ξ`).
pub const SEED_LEN: usize = 32;
/// Randomness length for hedged signing (`rnd`).
pub const RND_LEN: usize = 32;
/// Maximum allowed length of the FIPS 204 context string `ctx`.
pub const MAX_CTX_LEN: usize = 255;

/// Errors returned by ML-DSA operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlDsaError {
    /// Context string exceeds 255 bytes (FIPS 204 §5.2–5.3).
    ContextTooLong,
    /// Public key, secret key, or signature byte slice has the wrong length.
    InvalidLength,
    /// Signature verification failed (malformed hint, norm bound, or commitment mismatch).
    InvalidSignature,
}

impl core::fmt::Display for MlDsaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MlDsaError::ContextTooLong => f.write_str("ML-DSA context string exceeds 255 bytes"),
            MlDsaError::InvalidLength => f.write_str("invalid ML-DSA key or signature length"),
            MlDsaError::InvalidSignature => f.write_str("ML-DSA signature verification failed"),
        }
    }
}

/// Montgomery NTT zetas: `ζ^{BitRev8(k)} * 2^32 mod± q` for `k = 1..256` (`ζ = 1753`).
#[rustfmt::skip]
const ZETAS: [i32; N] = [
           0,    25847, -2608894,  -518909,   237124,  -777960,  -876248,   466468,
     1826347,  2353451,  -359251, -2091905,  3119733, -2884855,  3111497,  2680103,
     2725464,  1024112, -1079900,  3585928,  -549488, -1119584,  2619752, -2108549,
    -2118186, -3859737, -1399561, -3277672,  1757237,   -19422,  4010497,   280005,
     2706023,    95776,  3077325,  3530437, -1661693, -3592148, -2537516,  3915439,
    -3861115, -3043716,  3574422, -2867647,  3539968,  -300467,  2348700,  -539299,
    -1699267, -1643818,  3505694, -3821735,  3507263, -2140649, -1600420,  3699596,
      811944,   531354,   954230,  3881043,  3900724, -2556880,  2071892, -2797779,
    -3930395, -1528703, -3677745, -3041255, -1452451,  3475950,  2176455, -1585221,
    -1257611,  1939314, -4083598, -1000202, -3190144, -3157330, -3632928,   126922,
     3412210,  -983419,  2147896,  2715295, -2967645, -3693493,  -411027, -2477047,
     -671102, -1228525,   -22981, -1308169,  -381987,  1349076,  1852771, -1430430,
    -3343383,   264944,   508951,  3097992,    44288, -1100098,   904516,  3958618,
    -3724342,    -8578,  1653064, -3249728,  2389356,  -210977,   759969, -1316856,
      189548, -3553272,  3159746, -1851402, -2409325,  -177440,  1315589,  1341330,
     1285669, -1584928,  -812732, -1439742, -3019102, -3881060, -3628969,  3839961,
     2091667,  3407706,  2316500,  3817976, -3342478,  2244091, -2446433, -3562462,
      266997,  2434439, -1235728,  3513181, -3520352, -3759364, -1197226, -3193378,
      900702,  1859098,   909542,   819034,   495491, -1613174,   -43260,  -522500,
     -655327, -3122442,  2031748,  3207046, -3556995,  -525098,  -768622, -3595838,
      342297,   286988, -2437823,  4108315,  3437287, -3342277,  1735879,   203044,
     2842341,  2691481, -2590150,  1265009,  4055324,  1247620,  2486353,  1595974,
    -3767016,  1250494,  2635921, -3548272, -2994039,  1869119,  1903435, -1050970,
    -1333058,  1237275, -3318210, -1430225,  -451100,  1312455,  3306115, -1962642,
    -1279661,  1917081, -2546312, -1374803,  1500165,   777191,  2235880,  3406031,
     -542412, -2831860, -1671176, -1846953, -2584293, -3724270,   594136, -3776993,
    -2013608,  2432395,  2454455,  -164721,  1957272,  3369112,   185531, -1207385,
    -3183426,   162844,  1616392,  3014001,   810149,  1652634, -3694233, -1799107,
    -3038916,  3523897,  3866901,   269760,  2213111,  -975884,  1717735,   472078,
     -426683,  1723600, -1803090,  1910376, -1667432, -1104333,  -260646, -3833893,
    -2939036, -2235985,  -420899, -2286327,   183443,  -976891,  1612842, -3545687,
     -554416,  3919660,   -48306, -1362209,  3937738,  1400424,  -846154,  1976782,
];

/// Montgomery reduction: for `|a| < 2^31 * q`, returns `r ≡ a * 2^{-32} mod q` with `|r| < q`.
#[inline(always)]
fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - (t as i64) * (Q as i64)) >> 32) as i32
}

/// Centered modular reduction for `|a| <= 2^31 - 2^22`: returns `r ≡ a mod q` in `[-6283009, 6283008]`.
#[inline(always)]
fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

/// Constant-time conditional add `q` if `a < 0`. Maps `(-q, q)` to `[0, q)`.
#[inline(always)]
fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

/// Canonical reduction into `[0, q)`.
#[inline(always)]
fn freeze(a: i32) -> i32 {
    caddq(reduce32(a))
}

/// Centered representative in `[-(q-1)/2, (q-1)/2]`.
#[inline(always)]
fn center_mod_q(a: i32) -> i32 {
    let r = freeze(a);
    let mask = ((Q - 1) / 2 - r) >> 31;
    r - (mask & Q)
}

/// Constant-time `Power2Round` (FIPS 204 Algorithm 35): splits `r ∈ [0, q)` into
/// `(r1, r0)` with `r = r1 * 2^d + r0` and `r0 ∈ (-2^{d-1}, 2^{d-1}]`.
#[inline(always)]
fn power2round(r: i32) -> (i32, i32) {
    let r1 = (r + (1 << (D - 1)) - 1) >> D;
    let r0 = r - (r1 << D);
    (r1, r0)
}

/// Constant-time division-free `Decompose` (FIPS 204 Algorithm 36) for `r ∈ [0, q)`.
/// Supports `gamma2 = (q - 1) / 88` (ML-DSA-44) and `gamma2 = (q - 1) / 32` (ML-DSA-65).
#[inline(always)]
fn decompose(r: i32, gamma2_is_88: bool) -> (i32, i32) {
    let mut r1 = (r + 127) >> 7;
    let gamma2 = if gamma2_is_88 {
        // γ₂ = (q - 1) / 88 = 95232, m = 44.
        r1 = (r1 * 11_275 + (1 << 23)) >> 24;
        // Wrap r1 == 44 -> 0 in constant time.
        r1 ^= ((43 - r1) >> 31) & r1;
        95_232i32
    } else {
        // γ₂ = (q - 1) / 32 = 261888, m = 16.
        r1 = (r1 * 1_025 + (1 << 21)) >> 22;
        r1 &= 15;
        261_888i32
    };
    let mut r0 = r - r1 * 2 * gamma2;
    // If r0 > (q - 1) / 2 (which happens when r1 wrapped from m to 0), subtract q.
    r0 -= (((Q - 1) / 2 - r0) >> 31) & Q;
    (r1, r0)
}

/// Constant-time `MakeHint(z, r)` (FIPS 204 Algorithm 39): returns `1` iff
/// `HighBits(r) != HighBits(r + z)` (both reduced mod `q`), else `0`.
#[inline(always)]
fn make_hint(z: i32, r: i32, gamma2_is_88: bool) -> u8 {
    let (r1, _) = decompose(freeze(r), gamma2_is_88);
    let (v1, _) = decompose(freeze(r + z), gamma2_is_88);
    let diff = (r1 ^ v1) as u32;
    // Non-zero iff r1 != v1, mapped to 0 or 1 without branching.
    ((diff | diff.wrapping_neg()) >> 31) as u8
}

/// Constant-time `UseHint(h, r)` (FIPS 204 Algorithm 40) for `r ∈ [0, q)` and `h ∈ {0, 1}`.
#[inline(always)]
fn use_hint(h: u8, r: i32, gamma2_is_88: bool) -> i32 {
    let (r1, r0) = decompose(r, gamma2_is_88);
    let m = if gamma2_is_88 { 44 } else { 16 };
    // mask_h = -1 if h == 1 else 0; mask_pos = -1 if r0 > 0 else 0.
    let mask_h = -(h as i32);
    let mask_pos = (-r0) >> 31; // sign bit of (-r0) is 1 iff r0 > 0 (since |r0| <= γ₂ < 2^31).
    let up = r1 + 1 - ((((m - 2) - r1) >> 31) & m); // (r1 + 1) mod m
    let down = r1 - 1 + (((r1 - 1) >> 31) & m); // (r1 - 1) mod m
    let adjusted = (up & mask_pos) | (down & !mask_pos);
    (adjusted & mask_h) | (r1 & !mask_h)
}

/// A degree-255 polynomial in `R_q`. Wiped on drop if used for secret data via [`Poly::zeroize`].
#[derive(Clone)]
struct Poly {
    c: [i32; N],
}

impl Poly {
    const fn zero() -> Self {
        Self { c: [0; N] }
    }

    fn zeroize(&mut self) {
        for v in self.c.iter_mut() {
            *v = 0;
        }
        core::hint::black_box(&mut self.c);
    }

    /// Forward NTT (FIPS 204 Algorithm 41, Cooley-Tukey).
    fn ntt(&mut self) {
        let mut k = 0usize;
        let mut len = 128usize;
        while len >= 1 {
            let mut start = 0usize;
            while start < N {
                k += 1;
                let zeta = ZETAS[k] as i64;
                for j in start..start + len {
                    let t = montgomery_reduce(zeta * (self.c[j + len] as i64));
                    self.c[j + len] = self.c[j] - t;
                    self.c[j] += t;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    /// Inverse NTT (FIPS 204 Algorithm 42, Gentleman-Sande), scaling by `256^{-1} * R^2 mod q`.
    ///
    /// Reduces inputs first so intermediate butterfly sums stay strictly within `[-1.61e9, 1.61e9]`.
    fn inv_ntt(&mut self) {
        for v in self.c.iter_mut() {
            *v = reduce32(*v);
        }
        let mut k = 256usize;
        let mut len = 1usize;
        while len < N {
            let mut start = 0usize;
            while start < N {
                k -= 1;
                let zeta = (-ZETAS[k]) as i64;
                for j in start..start + len {
                    let t = self.c[j];
                    self.c[j] = t + self.c[j + len];
                    self.c[j + len] = montgomery_reduce(zeta * ((t - self.c[j + len]) as i64));
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for v in self.c.iter_mut() {
            *v = montgomery_reduce((INV_NTT_F as i64) * (*v as i64));
        }
    }

    /// Accumulates pointwise Montgomery product `self += a * b` in NTT domain.
    fn pointwise_acc(&mut self, a: &Poly, b: &Poly) {
        for i in 0..N {
            self.c[i] += montgomery_reduce((a.c[i] as i64) * (b.c[i] as i64));
        }
    }

    /// Pointwise Montgomery product `out = a * b` in NTT domain.
    fn pointwise_mul(a: &Poly, b: &Poly) -> Poly {
        let mut out = Poly::zero();
        for i in 0..N {
            out.c[i] = montgomery_reduce((a.c[i] as i64) * (b.c[i] as i64));
        }
        out
    }

    /// Constant-time infinity-norm check: returns non-zero `u32` iff any coefficient has
    /// `|center_mod_q(c)| >= bound`. Never exits early.
    fn ct_exceeds_norm(&self, bound: i32) -> u32 {
        let mut bad = 0u32;
        for &coeff in &self.c {
            let c = center_mod_q(coeff);
            let s = c >> 31;
            let abs_c = (c ^ s) - s;
            bad |= ((bound - 1 - abs_c) >> 31) as u32;
        }
        bad
    }
}

/// FIPS 204 Algorithm 30 (`RejNTTPoly`): expands `Â[i][j]` in NTT domain into `poly`.
fn sample_a_poly_into(rho: &[u8; 32], j: u8, i: u8, poly: &mut Poly) {
    let mut xof = Shake128::new();
    xof.update(rho);
    xof.update(&[j, i]);
    let mut reader = xof.finalize_xof();

    let mut buf = [0u8; 168];
    let mut cnt = 0usize;
    while cnt < N {
        reader.read(&mut buf);
        let mut pos = 0usize;
        while pos + 3 <= buf.len() && cnt < N {
            let t = (buf[pos] as u32)
                | ((buf[pos + 1] as u32) << 8)
                | (((buf[pos + 2] & 0x7f) as u32) << 16);
            pos += 3;
            if (t as i32) < Q {
                poly.c[cnt] = t as i32;
                cnt += 1;
            }
        }
    }
}

/// Convenience wrapper returning `Â[i][j]` by value.
fn sample_a_poly(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut poly = Poly::zero();
    sample_a_poly_into(rho, j, i, &mut poly);
    poly
}

/// FIPS 204 Algorithm 31 (`RejBoundedPoly`): expands secret error polynomial with entries in `[-η, η]`.
fn sample_eta_poly(rho_prime: &[u8; 64], nonce: u16, eta_is_2: bool) -> Poly {
    let mut xof = Shake256::new();
    xof.update(rho_prime);
    xof.update(&nonce.to_le_bytes());
    let mut reader = xof.finalize_xof();

    let mut poly = Poly::zero();
    let mut buf = [0u8; 136];
    let mut cnt = 0usize;
    while cnt < N {
        reader.read(&mut buf);
        for &b in &buf {
            let z0 = (b & 0x0f) as i32;
            let z1 = (b >> 4) as i32;
            if eta_is_2 {
                if z0 < 15 && cnt < N {
                    // Constant-time z0 mod 5 for z0 ∈ 0..15: floor(z0 * 205 / 1024).
                    let q5 = (z0 * 205) >> 10;
                    poly.c[cnt] = 2 - (z0 - 5 * q5);
                    cnt += 1;
                }
                if z1 < 15 && cnt < N {
                    let q5 = (z1 * 205) >> 10;
                    poly.c[cnt] = 2 - (z1 - 5 * q5);
                    cnt += 1;
                }
            } else {
                if z0 < 9 && cnt < N {
                    poly.c[cnt] = 4 - z0;
                    cnt += 1;
                }
                if z1 < 9 && cnt < N {
                    poly.c[cnt] = 4 - z1;
                    cnt += 1;
                }
            }
            if cnt == N {
                break;
            }
        }
    }
    zeroize(&mut buf);
    poly
}

/// FIPS 204 Algorithm 29 (`SampleInBall`): samples challenge polynomial `c` with `τ` entries in `{-1, 1}`.
fn sample_in_ball(c_tilde: &[u8], tau: usize) -> Poly {
    let mut xof = Shake256::new();
    xof.update(c_tilde);
    let mut reader = xof.finalize_xof();

    let mut sign_bytes = [0u8; 8];
    reader.read(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);

    let mut c = Poly::zero();
    let mut byte = [0u8; 1];
    for i in (N - tau)..N {
        let j = loop {
            reader.read(&mut byte);
            if (byte[0] as usize) <= i {
                break byte[0] as usize;
            }
        };
        c.c[i] = c.c[j];
        c.c[j] = 1 - 2 * ((signs & 1) as i32);
        signs >>= 1;
    }
    c
}

/// FIPS 204 Algorithm 34 (`ExpandMask` for one polynomial `y[j]`).
fn sample_mask_poly(rho_pp: &[u8; 64], nonce: u16, gamma1_is_17: bool) -> Poly {
    let mut xof = Shake256::new();
    xof.update(rho_pp);
    xof.update(&nonce.to_le_bytes());
    let mut reader = xof.finalize_xof();

    if gamma1_is_17 {
        let mut buf = [0u8; 576];
        reader.read(&mut buf);
        let p = unpack_z_18(&buf);
        zeroize(&mut buf);
        p
    } else {
        let mut buf = [0u8; 640];
        reader.read(&mut buf);
        let p = unpack_z_20(&buf);
        zeroize(&mut buf);
        p
    }
}

// --- Bit packing / unpacking (FIPS 204 Algorithms 16–28) ---

/// Packs `t1` (10 bits/coeff, 320 bytes).
fn pack_t1(p: &Poly, out: &mut [u8]) {
    for i in 0..64 {
        let c0 = p.c[4 * i] as u32;
        let c1 = p.c[4 * i + 1] as u32;
        let c2 = p.c[4 * i + 2] as u32;
        let c3 = p.c[4 * i + 3] as u32;
        let o = &mut out[5 * i..5 * i + 5];
        o[0] = c0 as u8;
        o[1] = ((c0 >> 8) | (c1 << 2)) as u8;
        o[2] = ((c1 >> 6) | (c2 << 4)) as u8;
        o[3] = ((c2 >> 4) | (c3 << 6)) as u8;
        o[4] = (c3 >> 2) as u8;
    }
}

/// Unpacks `t1` (10 bits/coeff, 320 bytes) and shifts left by `D = 13` into `p`.
fn unpack_t1_shifted_into(bytes: &[u8], p: &mut Poly) {
    for i in 0..64 {
        let b = &bytes[5 * i..5 * i + 5];
        let c0 = ((b[0] as u32) | ((b[1] as u32) << 8)) & 0x3ff;
        let c1 = (((b[1] as u32) >> 2) | ((b[2] as u32) << 6)) & 0x3ff;
        let c2 = (((b[2] as u32) >> 4) | ((b[3] as u32) << 4)) & 0x3ff;
        let c3 = (((b[3] as u32) >> 6) | ((b[4] as u32) << 2)) & 0x3ff;
        p.c[4 * i] = (c0 << D) as i32;
        p.c[4 * i + 1] = (c1 << D) as i32;
        p.c[4 * i + 2] = (c2 << D) as i32;
        p.c[4 * i + 3] = (c3 << D) as i32;
    }
}

/// Packs `t0` (`2^12 - coeff`, 13 bits/coeff, 416 bytes).
fn pack_t0(p: &Poly, out: &mut [u8]) {
    const BASE: i32 = 1 << (D - 1);
    for i in 0..32 {
        let mut t = [0u32; 8];
        for j in 0..8 {
            t[j] = (BASE - p.c[8 * i + j]) as u32;
        }
        let o = &mut out[13 * i..13 * i + 13];
        o[0] = t[0] as u8;
        o[1] = ((t[0] >> 8) | (t[1] << 5)) as u8;
        o[2] = (t[1] >> 3) as u8;
        o[3] = ((t[1] >> 11) | (t[2] << 2)) as u8;
        o[4] = ((t[2] >> 6) | (t[3] << 7)) as u8;
        o[5] = (t[3] >> 1) as u8;
        o[6] = ((t[3] >> 9) | (t[4] << 4)) as u8;
        o[7] = (t[4] >> 4) as u8;
        o[8] = ((t[4] >> 12) | (t[5] << 1)) as u8;
        o[9] = ((t[5] >> 7) | (t[6] << 6)) as u8;
        o[10] = (t[6] >> 2) as u8;
        o[11] = ((t[6] >> 10) | (t[7] << 3)) as u8;
        o[12] = (t[7] >> 5) as u8;
    }
}

/// Unpacks `t0` (13 bits/coeff, 416 bytes).
fn unpack_t0(bytes: &[u8]) -> Poly {
    const BASE: i32 = 1 << (D - 1);
    let mut p = Poly::zero();
    for i in 0..32 {
        let b = &bytes[13 * i..13 * i + 13];
        let t0 = ((b[0] as u32) | ((b[1] as u32) << 8)) & 0x1fff;
        let t1 = (((b[1] as u32) >> 5) | ((b[2] as u32) << 3) | ((b[3] as u32) << 11)) & 0x1fff;
        let t2 = (((b[3] as u32) >> 2) | ((b[4] as u32) << 6)) & 0x1fff;
        let t3 = (((b[4] as u32) >> 7) | ((b[5] as u32) << 1) | ((b[6] as u32) << 9)) & 0x1fff;
        let t4 = (((b[6] as u32) >> 4) | ((b[7] as u32) << 4) | ((b[8] as u32) << 12)) & 0x1fff;
        let t5 = (((b[8] as u32) >> 1) | ((b[9] as u32) << 7)) & 0x1fff;
        let t6 = (((b[9] as u32) >> 6) | ((b[10] as u32) << 2) | ((b[11] as u32) << 10)) & 0x1fff;
        let t7 = (((b[11] as u32) >> 3) | ((b[12] as u32) << 5)) & 0x1fff;
        p.c[8 * i] = BASE - t0 as i32;
        p.c[8 * i + 1] = BASE - t1 as i32;
        p.c[8 * i + 2] = BASE - t2 as i32;
        p.c[8 * i + 3] = BASE - t3 as i32;
        p.c[8 * i + 4] = BASE - t4 as i32;
        p.c[8 * i + 5] = BASE - t5 as i32;
        p.c[8 * i + 6] = BASE - t6 as i32;
        p.c[8 * i + 7] = BASE - t7 as i32;
    }
    p
}

/// Packs `s1` or `s2` (`η - coeff`): 3 bits/coeff (96 B) for `η = 2`, 4 bits/coeff (128 B) for `η = 4`.
fn pack_eta(p: &Poly, eta_is_2: bool, out: &mut [u8]) {
    if eta_is_2 {
        for i in 0..32 {
            let mut t = [0u32; 8];
            for j in 0..8 {
                t[j] = (2 - p.c[8 * i + j]) as u32;
            }
            let o = &mut out[3 * i..3 * i + 3];
            o[0] = (t[0] | (t[1] << 3) | (t[2] << 6)) as u8;
            o[1] = ((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7)) as u8;
            o[2] = ((t[5] >> 1) | (t[6] << 2) | (t[7] << 5)) as u8;
        }
    } else {
        for i in 0..128 {
            let t0 = (4 - p.c[2 * i]) as u8;
            let t1 = (4 - p.c[2 * i + 1]) as u8;
            out[i] = t0 | (t1 << 4);
        }
    }
}

/// Unpacks `s1` or `s2`.
fn unpack_eta(bytes: &[u8], eta_is_2: bool) -> Poly {
    let mut p = Poly::zero();
    if eta_is_2 {
        for i in 0..32 {
            let b = &bytes[3 * i..3 * i + 3];
            let t0 = (b[0] & 7) as i32;
            let t1 = ((b[0] >> 3) & 7) as i32;
            let t2 = (((b[0] >> 6) | (b[1] << 2)) & 7) as i32;
            let t3 = ((b[1] >> 1) & 7) as i32;
            let t4 = ((b[1] >> 4) & 7) as i32;
            let t5 = (((b[1] >> 7) | (b[2] << 1)) & 7) as i32;
            let t6 = ((b[2] >> 2) & 7) as i32;
            let t7 = ((b[2] >> 5) & 7) as i32;
            p.c[8 * i] = 2 - t0;
            p.c[8 * i + 1] = 2 - t1;
            p.c[8 * i + 2] = 2 - t2;
            p.c[8 * i + 3] = 2 - t3;
            p.c[8 * i + 4] = 2 - t4;
            p.c[8 * i + 5] = 2 - t5;
            p.c[8 * i + 6] = 2 - t6;
            p.c[8 * i + 7] = 2 - t7;
        }
    } else {
        for i in 0..128 {
            let t0 = (bytes[i] & 0x0f) as i32;
            let t1 = (bytes[i] >> 4) as i32;
            p.c[2 * i] = 4 - t0;
            p.c[2 * i + 1] = 4 - t1;
        }
    }
    p
}

/// Packs `z` for ML-DSA-44 (`γ₁ = 2^17`, 18 bits/coeff, 576 bytes).
fn pack_z_18(p: &Poly, out: &mut [u8]) {
    const G1: i32 = 1 << 17;
    for i in 0..64 {
        let t0 = (G1 - center_mod_q(p.c[4 * i])) as u32;
        let t1 = (G1 - center_mod_q(p.c[4 * i + 1])) as u32;
        let t2 = (G1 - center_mod_q(p.c[4 * i + 2])) as u32;
        let t3 = (G1 - center_mod_q(p.c[4 * i + 3])) as u32;
        let o = &mut out[9 * i..9 * i + 9];
        o[0] = t0 as u8;
        o[1] = (t0 >> 8) as u8;
        o[2] = ((t0 >> 16) | (t1 << 2)) as u8;
        o[3] = (t1 >> 6) as u8;
        o[4] = ((t1 >> 14) | (t2 << 4)) as u8;
        o[5] = (t2 >> 4) as u8;
        o[6] = ((t2 >> 12) | (t3 << 6)) as u8;
        o[7] = (t3 >> 2) as u8;
        o[8] = (t3 >> 10) as u8;
    }
}

/// Unpacks `z` / `y` for ML-DSA-44 (`γ₁ = 2^17`, 18 bits/coeff, 576 bytes).
fn unpack_z_18(bytes: &[u8]) -> Poly {
    const G1: i32 = 1 << 17;
    let mut p = Poly::zero();
    for i in 0..64 {
        let b = &bytes[9 * i..9 * i + 9];
        let t0 = ((b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16)) & 0x3_ffff;
        let t1 = (((b[2] as u32) >> 2) | ((b[3] as u32) << 6) | ((b[4] as u32) << 14)) & 0x3_ffff;
        let t2 = (((b[4] as u32) >> 4) | ((b[5] as u32) << 4) | ((b[6] as u32) << 12)) & 0x3_ffff;
        let t3 = (((b[6] as u32) >> 6) | ((b[7] as u32) << 2) | ((b[8] as u32) << 10)) & 0x3_ffff;
        p.c[4 * i] = G1 - t0 as i32;
        p.c[4 * i + 1] = G1 - t1 as i32;
        p.c[4 * i + 2] = G1 - t2 as i32;
        p.c[4 * i + 3] = G1 - t3 as i32;
    }
    p
}

/// Packs `z` for ML-DSA-65 (`γ₁ = 2^19`, 20 bits/coeff, 640 bytes).
fn pack_z_20(p: &Poly, out: &mut [u8]) {
    const G1: i32 = 1 << 19;
    for i in 0..128 {
        let t0 = (G1 - center_mod_q(p.c[2 * i])) as u32;
        let t1 = (G1 - center_mod_q(p.c[2 * i + 1])) as u32;
        let o = &mut out[5 * i..5 * i + 5];
        o[0] = t0 as u8;
        o[1] = (t0 >> 8) as u8;
        o[2] = ((t0 >> 16) | (t1 << 4)) as u8;
        o[3] = (t1 >> 4) as u8;
        o[4] = (t1 >> 12) as u8;
    }
}

/// Unpacks `z` / `y` for ML-DSA-65 (`γ₁ = 2^19`, 20 bits/coeff, 640 bytes).
fn unpack_z_20(bytes: &[u8]) -> Poly {
    const G1: i32 = 1 << 19;
    let mut p = Poly::zero();
    for i in 0..128 {
        let b = &bytes[5 * i..5 * i + 5];
        let t0 = ((b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16)) & 0xf_ffff;
        let t1 = (((b[2] as u32) >> 4) | ((b[3] as u32) << 4) | ((b[4] as u32) << 12)) & 0xf_ffff;
        p.c[2 * i] = G1 - t0 as i32;
        p.c[2 * i + 1] = G1 - t1 as i32;
    }
    p
}

/// Packs one `w1` polynomial into `buf` (192 B for ML-DSA-44, 128 B for ML-DSA-65) and returns
/// the number of bytes written.
fn pack_w1(p: &Poly, gamma2_is_88: bool, out: &mut [u8; 192]) -> usize {
    if gamma2_is_88 {
        // 6 bits/coeff -> 192 bytes.
        for i in 0..64 {
            let c0 = p.c[4 * i] as u8;
            let c1 = p.c[4 * i + 1] as u8;
            let c2 = p.c[4 * i + 2] as u8;
            let c3 = p.c[4 * i + 3] as u8;
            out[3 * i] = c0 | (c1 << 6);
            out[3 * i + 1] = (c1 >> 2) | (c2 << 4);
            out[3 * i + 2] = (c2 >> 4) | (c3 << 2);
        }
        192
    } else {
        // 4 bits/coeff -> 128 bytes.
        for i in 0..128 {
            out[i] = (p.c[2 * i] as u8) | ((p.c[2 * i + 1] as u8) << 4);
        }
        128
    }
}

/// Internal parameter descriptor shared by ML-DSA-44 and ML-DSA-65.
trait Params {
    const K: usize;
    const L: usize;
    const TAU: usize;
    const CTILDE_LEN: usize;
    const GAMMA1: i32;
    const GAMMA2: i32;
    const GAMMA2_IS_88: bool;
    const ETA_IS_2: bool;
    const BETA: i32;
    const OMEGA: usize;
    const ETA_POLY_BYTES: usize;
    const Z_POLY_BYTES: usize;
    const PK_LEN: usize;
    const SIG_LEN: usize;
}

struct P44;
impl Params for P44 {
    const K: usize = 4;
    const L: usize = 4;
    const TAU: usize = 39;
    const CTILDE_LEN: usize = 32;
    const GAMMA1: i32 = 1 << 17;
    const GAMMA2: i32 = 95_232;
    const GAMMA2_IS_88: bool = true;
    const ETA_IS_2: bool = true;
    const BETA: i32 = 78;
    const OMEGA: usize = 80;
    const ETA_POLY_BYTES: usize = 96;
    const Z_POLY_BYTES: usize = 576;
    const PK_LEN: usize = 1312;
    const SIG_LEN: usize = 2420;
}

struct P65;
impl Params for P65 {
    const K: usize = 6;
    const L: usize = 5;
    const TAU: usize = 49;
    const CTILDE_LEN: usize = 48;
    const GAMMA1: i32 = 1 << 19;
    const GAMMA2: i32 = 261_888;
    const GAMMA2_IS_88: bool = false;
    const ETA_IS_2: bool = false;
    const BETA: i32 = 196;
    const OMEGA: usize = 55;
    const ETA_POLY_BYTES: usize = 128;
    const Z_POLY_BYTES: usize = 640;
    const PK_LEN: usize = 1952;
    const SIG_LEN: usize = 3309;
}

/// FIPS 204 Algorithm 6 (`ML-DSA.KeyGen_internal`), streaming `Â` one polynomial at a time.
fn keygen_impl<P: Params>(seed: &[u8; SEED_LEN], pk: &mut [u8], sk: &mut [u8]) {
    // (ρ, ρ', K) = H(ξ || k || l, 128)
    let mut expanded = [0u8; 128];
    let mut xof = Shake256::new();
    xof.update(seed);
    xof.update(&[P::K as u8, P::L as u8]);
    xof.finalize_xof().read(&mut expanded);

    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut k_seed = [0u8; 32];
    rho.copy_from_slice(&expanded[0..32]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    k_seed.copy_from_slice(&expanded[96..128]);
    zeroize(&mut expanded);

    pk[0..32].copy_from_slice(&rho);
    sk[0..32].copy_from_slice(&rho);
    sk[32..64].copy_from_slice(&k_seed);
    zeroize(&mut k_seed);

    let s1_off = 128;
    let s2_off = s1_off + P::L * P::ETA_POLY_BYTES;
    let t0_off = s2_off + P::K * P::ETA_POLY_BYTES;

    // Sample s1[0..L], pack into sk, and keep NTT(s1) in a small fixed array (max 5 polys).
    let mut s1_hat = [const { Poly::zero() }; 5];
    for j in 0..P::L {
        let mut p = sample_eta_poly(&rho_prime, j as u16, P::ETA_IS_2);
        pack_eta(
            &p,
            P::ETA_IS_2,
            &mut sk[s1_off + j * P::ETA_POLY_BYTES..s1_off + (j + 1) * P::ETA_POLY_BYTES],
        );
        p.ntt();
        s1_hat[j] = p;
    }

    // For each row i = 0..K: compute t[i] = InvNTT(Σ_j Â[i][j] * s1_hat[j]) + s2[i],
    // split with Power2Round, and pack s2[i], t1[i], t0[i].
    for i in 0..P::K {
        let mut acc = Poly::zero();
        for (j, s1_j) in s1_hat.iter().enumerate().take(P::L) {
            let a_ij = sample_a_poly(&rho, j as u8, i as u8);
            acc.pointwise_acc(&a_ij, s1_j);
        }
        acc.inv_ntt();

        let mut s2_i = sample_eta_poly(&rho_prime, (P::L + i) as u16, P::ETA_IS_2);
        pack_eta(
            &s2_i,
            P::ETA_IS_2,
            &mut sk[s2_off + i * P::ETA_POLY_BYTES..s2_off + (i + 1) * P::ETA_POLY_BYTES],
        );

        let mut t1_i = Poly::zero();
        let mut t0_i = Poly::zero();
        for n in 0..N {
            let r = freeze(acc.c[n] + s2_i.c[n]);
            let (r1, r0) = power2round(r);
            t1_i.c[n] = r1;
            t0_i.c[n] = r0;
        }
        pack_t1(&t1_i, &mut pk[32 + i * 320..32 + (i + 1) * 320]);
        pack_t0(&t0_i, &mut sk[t0_off + i * 416..t0_off + (i + 1) * 416]);

        acc.zeroize();
        s2_i.zeroize();
        t0_i.zeroize();
    }

    // tr = H(pk, 64)
    let mut tr = [0u8; 64];
    Shake256::xof(&pk[..P::PK_LEN], &mut tr);
    sk[64..128].copy_from_slice(&tr);

    zeroize(&mut rho_prime);
    for p in s1_hat.iter_mut() {
        p.zeroize();
    }
}

/// Computes `μ = H(tr || M', 64)` for either external pure (`ctx = Some(ctx)`) or internal (`ctx = None`).
fn compute_mu(tr: &[u8; 64], msg: &[u8], ctx: Option<&[u8]>) -> [u8; 64] {
    let mut xof = Shake256::new();
    xof.update(tr);
    if let Some(c) = ctx {
        xof.update(&[0u8, c.len() as u8]);
        xof.update(c);
    }
    xof.update(msg);
    let mut mu = [0u8; 64];
    xof.finalize_xof().read(&mut mu);
    mu
}

/// FIPS 204 Algorithm 7 (`ML-DSA.Sign_internal`) given `μ` (64 B) and `rnd` (32 B).
fn sign_mu_impl<P: Params>(sk: &[u8], mu: &[u8; 64], rnd: &[u8; RND_LEN], sig: &mut [u8]) {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&sk[0..32]);
    let k_seed = &sk[32..64];

    // ρ'' = H(K || rnd || μ, 64)
    let mut rho_pp = [0u8; 64];
    let mut xof = Shake256::new();
    xof.update(k_seed);
    xof.update(rnd);
    xof.update(mu);
    xof.finalize_xof().read(&mut rho_pp);

    let s1_off = 128;
    let s2_off = s1_off + P::L * P::ETA_POLY_BYTES;
    let t0_off = s2_off + P::K * P::ETA_POLY_BYTES;

    let mut kappa: u16 = 0;
    let mut y_hat = [const { Poly::zero() }; 5];
    let mut w = [const { Poly::zero() }; 6];
    let mut w1_buf = [0u8; 192];

    loop {
        // 1. Sample y[0..L] and transform to NTT domain.
        for (j, y_slot) in y_hat.iter_mut().enumerate().take(P::L) {
            let mut yj = sample_mask_poly(&rho_pp, kappa + j as u16, P::GAMMA2_IS_88);
            yj.ntt();
            *y_slot = yj;
        }

        // 2. Compute w = InvNTT(Â * y_hat) and stream w1Encode(HighBits(w)) into SHAKE256 for c̃.
        let mut h_c = Shake256::new();
        h_c.update(mu);
        for (i, w_slot) in w.iter_mut().enumerate().take(P::K) {
            let mut acc = Poly::zero();
            for (j, yj) in y_hat.iter().enumerate().take(P::L) {
                let a_ij = sample_a_poly(&rho, j as u8, i as u8);
                acc.pointwise_acc(&a_ij, yj);
            }
            acc.inv_ntt();
            let mut w1_i = Poly::zero();
            for n in 0..N {
                let wf = freeze(acc.c[n]);
                acc.c[n] = wf;
                w1_i.c[n] = decompose(wf, P::GAMMA2_IS_88).0;
            }
            let w1_len = pack_w1(&w1_i, P::GAMMA2_IS_88, &mut w1_buf);
            h_c.update(&w1_buf[..w1_len]);
            *w_slot = acc;
        }

        let mut c_tilde = [0u8; 48];
        h_c.finalize_xof().read(&mut c_tilde[..P::CTILDE_LEN]);

        // 3. Challenge c = SampleInBall(c̃), NTT(c).
        let mut c_hat = sample_in_ball(&c_tilde[..P::CTILDE_LEN], P::TAU);
        c_hat.ntt();

        // 4. Compute z[j] = y[j] + InvNTT(c_hat * NTT(s1[j])), check ||z||_∞ < γ₁ - β, and
        //    pack directly into sig (overwritten on retry). No early exit on secret z!
        let mut reject: u32 = 0;
        let z_base = P::CTILDE_LEN;
        for j in 0..P::L {
            let mut s1_j = unpack_eta(
                &sk[s1_off + j * P::ETA_POLY_BYTES..s1_off + (j + 1) * P::ETA_POLY_BYTES],
                P::ETA_IS_2,
            );
            s1_j.ntt();
            let mut cs1_j = Poly::pointwise_mul(&c_hat, &s1_j);
            s1_j.zeroize();
            cs1_j.inv_ntt();

            // Re-sample y[j] from (ρ'', κ + j) so we didn't have to keep both y and y_hat in RAM.
            let mut z_j = sample_mask_poly(&rho_pp, kappa + j as u16, P::GAMMA2_IS_88);
            for n in 0..N {
                z_j.c[n] += cs1_j.c[n];
            }
            cs1_j.zeroize();

            reject |= z_j.ct_exceeds_norm(P::GAMMA1 - P::BETA);
            let dst = &mut sig[z_base + j * P::Z_POLY_BYTES..z_base + (j + 1) * P::Z_POLY_BYTES];
            if P::GAMMA2_IS_88 {
                pack_z_18(&z_j, dst);
            } else {
                pack_z_20(&z_j, dst);
            }
            z_j.zeroize();
        }

        // 5. For each row i = 0..K: compute cs2[i], r0 = LowBits(w[i] - cs2[i]), check ||r0||_∞ < γ₂ - β,
        //    compute ct0[i], check ||ct0||_∞ < γ₂, and compute hints h[i] = MakeHint(-ct0[i], w[i] - cs2[i] + ct0[i]).
        let hint_base = z_base + P::L * P::Z_POLY_BYTES;
        sig[hint_base..P::SIG_LEN].fill(0);
        let mut hint_count = 0usize;

        for i in 0..P::K {
            let mut s2_i = unpack_eta(
                &sk[s2_off + i * P::ETA_POLY_BYTES..s2_off + (i + 1) * P::ETA_POLY_BYTES],
                P::ETA_IS_2,
            );
            s2_i.ntt();
            let mut cs2_i = Poly::pointwise_mul(&c_hat, &s2_i);
            s2_i.zeroize();
            cs2_i.inv_ntt();

            // w_minus_cs2 = w[i] - cs2[i], check ||LowBits(w_minus_cs2)||_∞ < γ₂ - β.
            let mut w_minus_cs2 = Poly::zero();
            let mut r0_poly = Poly::zero();
            for n in 0..N {
                let v = freeze(w[i].c[n] - cs2_i.c[n]);
                w_minus_cs2.c[n] = v;
                r0_poly.c[n] = decompose(v, P::GAMMA2_IS_88).1;
            }
            cs2_i.zeroize();
            reject |= r0_poly.ct_exceeds_norm(P::GAMMA2 - P::BETA);
            r0_poly.zeroize();

            let mut t0_i = unpack_t0(&sk[t0_off + i * 416..t0_off + (i + 1) * 416]);
            t0_i.ntt();
            let mut ct0_i = Poly::pointwise_mul(&c_hat, &t0_i);
            t0_i.zeroize();
            ct0_i.inv_ntt();
            reject |= ct0_i.ct_exceeds_norm(P::GAMMA2);

            for n in 0..N {
                let ct0_n = center_mod_q(ct0_i.c[n]);
                let h_bit = make_hint(-ct0_n, w_minus_cs2.c[n] + ct0_n, P::GAMMA2_IS_88);
                if h_bit != 0 {
                    if hint_count < P::OMEGA {
                        sig[hint_base + hint_count] = n as u8;
                    }
                    hint_count += 1;
                }
            }
            sig[hint_base + P::OMEGA + i] = hint_count as u8;

            w_minus_cs2.zeroize();
            ct0_i.zeroize();
        }

        // Combine hint weight check with norm checks before deciding to accept or retry.
        let hint_overflow = ((P::OMEGA as i32 - hint_count as i32) >> 31) as u32;
        reject |= hint_overflow;

        if core::hint::black_box(reject) == 0 {
            sig[..P::CTILDE_LEN].copy_from_slice(&c_tilde[..P::CTILDE_LEN]);
            break;
        }
        kappa = kappa.wrapping_add(P::L as u16);
    }

    zeroize(&mut rho_pp);
    for p in y_hat.iter_mut() {
        p.zeroize();
    }
    for p in w.iter_mut() {
        p.zeroize();
    }
}

/// FIPS 204 Algorithm 8 (`ML-DSA.Verify_internal`) given `μ` (64 B).
///
/// Streams `Â[i][j]`, `t1[i]`, and `w1Encode(w1'[i])` row by row so stack usage stays compact
/// (~8 KiB for ML-DSA-44, ~9 KiB for ML-DSA-65) on Cortex-M0+ and Cortex-M4F.
fn verify_mu_impl<P: Params, const L: usize>(
    pk: &[u8],
    mu: &[u8; 64],
    sig: &[u8],
) -> Result<(), MlDsaError> {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[0..32]);

    let c_tilde = &sig[0..P::CTILDE_LEN];
    let z_base = P::CTILDE_LEN;
    let hint_base = z_base + P::L * P::Z_POLY_BYTES;
    let hint_bytes = &sig[hint_base..P::SIG_LEN];

    // 1. Validate hint encoding strictly (FIPS 204 Algorithm 21: HintBitUnpack).
    let mut prev_end = 0usize;
    for i in 0..P::K {
        let end = hint_bytes[P::OMEGA + i] as usize;
        if end < prev_end || end > P::OMEGA {
            return Err(MlDsaError::InvalidSignature);
        }
        for idx in (prev_end + 1)..end {
            if hint_bytes[idx] <= hint_bytes[idx - 1] {
                return Err(MlDsaError::InvalidSignature);
            }
        }
        prev_end = end;
    }
    for &pad in &hint_bytes[prev_end..P::OMEGA] {
        if pad != 0 {
            return Err(MlDsaError::InvalidSignature);
        }
    }

    // 2. Unpack z[0..L], verify ||z||_∞ < γ₁ - β, and transform to NTT(z).
    let mut z_hat = [const { Poly::zero() }; L];
    let mut norm_bad = 0u32;
    for (j, z_slot) in z_hat.iter_mut().enumerate() {
        let src = &sig[z_base + j * P::Z_POLY_BYTES..z_base + (j + 1) * P::Z_POLY_BYTES];
        let mut zj = if P::GAMMA2_IS_88 {
            unpack_z_18(src)
        } else {
            unpack_z_20(src)
        };
        norm_bad |= zj.ct_exceeds_norm(P::GAMMA1 - P::BETA);
        zj.ntt();
        *z_slot = zj;
    }
    if norm_bad != 0 {
        return Err(MlDsaError::InvalidSignature);
    }

    // 3. Challenge c_hat = NTT(SampleInBall(c̃)).
    let mut c_hat = sample_in_ball(c_tilde, P::TAU);
    c_hat.ntt();

    // 4. Row-by-row: w'_Approx[i] = InvNTT(Σ_j Â[i][j]*z_hat[j] - c_hat*NTT(t1[i]*2^d)),
    //    apply UseHint(h[i], w'_Approx[i]) in place, and stream w1Encode into SHAKE256.
    let mut h_c = Shake256::new();
    h_c.update(mu);
    let mut w1_buf = [0u8; 192];
    let mut hint_start = 0usize;
    let mut acc = Poly::zero();
    let mut tmp = Poly::zero();

    for i in 0..P::K {
        acc.c.fill(0);
        for (j, zj) in z_hat.iter().enumerate() {
            sample_a_poly_into(&rho, j as u8, i as u8, &mut tmp);
            acc.pointwise_acc(&tmp, zj);
        }

        unpack_t1_shifted_into(&pk[32 + i * 320..32 + (i + 1) * 320], &mut tmp);
        tmp.ntt();
        for n in 0..N {
            let ct1 = montgomery_reduce((c_hat.c[n] as i64) * (tmp.c[n] as i64));
            acc.c[n] -= ct1;
        }
        acc.inv_ntt();

        // Extract row i's hint bitmap from the validated sparse encoding and apply UseHint in place.
        let hint_end = hint_bytes[P::OMEGA + i] as usize;
        let mut h_row = [0u8; N];
        for &pos in &hint_bytes[hint_start..hint_end] {
            h_row[pos as usize] = 1;
        }
        hint_start = hint_end;

        for n in 0..N {
            acc.c[n] = use_hint(h_row[n], freeze(acc.c[n]), P::GAMMA2_IS_88);
        }
        let w1_len = pack_w1(&acc, P::GAMMA2_IS_88, &mut w1_buf);
        h_c.update(&w1_buf[..w1_len]);
    }

    let mut c_tilde_prime = [0u8; 48];
    h_c.finalize_xof().read(&mut c_tilde_prime[..P::CTILDE_LEN]);

    if !ct_eq(c_tilde, &c_tilde_prime[..P::CTILDE_LEN]) {
        return Err(MlDsaError::InvalidSignature);
    }
    Ok(())
}

/// Macro generating the typed public API for each ML-DSA parameter set (`dsa44`, `dsa65`).
macro_rules! define_param_module {
    ($mod_name:ident, $doc:expr, $param:ty, $l:expr, $pk_len:expr, $sk_len:expr, $sig_len:expr) => {
        #[doc = $doc]
        pub mod $mod_name {
            use super::*;

            /// Encoded public (verifying) key length in bytes.
            pub const PK_LEN: usize = $pk_len;
            /// Encoded secret (signing) key length in bytes.
            pub const SK_LEN: usize = $sk_len;
            /// Encoded signature length in bytes.
            pub const SIG_LEN: usize = $sig_len;

            /// ML-DSA verifying (public) key.
            #[derive(Clone, PartialEq, Eq)]
            pub struct VerifyingKey {
                bytes: [u8; PK_LEN],
            }

            impl core::fmt::Debug for VerifyingKey {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.debug_struct("VerifyingKey")
                        .field("len", &PK_LEN)
                        .finish_non_exhaustive()
                }
            }

            impl VerifyingKey {
                /// Wraps a raw encoded verifying key.
                pub const fn from_bytes(bytes: [u8; PK_LEN]) -> Self {
                    Self { bytes }
                }

                /// Parses a verifying key from a byte slice.
                pub fn from_slice(slice: &[u8]) -> Result<Self, MlDsaError> {
                    let bytes: [u8; PK_LEN] =
                        slice.try_into().map_err(|_| MlDsaError::InvalidLength)?;
                    Ok(Self { bytes })
                }

                /// Returns the encoded verifying key bytes.
                pub const fn as_bytes(&self) -> &[u8; PK_LEN] {
                    &self.bytes
                }

                /// Verifies a pure ML-DSA signature over `msg` with context `ctx` (FIPS 204 Algorithm 3).
                pub fn verify(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    sig: &[u8; SIG_LEN],
                ) -> Result<(), MlDsaError> {
                    if ctx.len() > MAX_CTX_LEN {
                        return Err(MlDsaError::ContextTooLong);
                    }
                    let mut tr = [0u8; 64];
                    Shake256::xof(&self.bytes, &mut tr);
                    let mu = compute_mu(&tr, msg, Some(ctx));
                    verify_mu_impl::<$param, $l>(&self.bytes, &mu, sig)
                }

                /// Verifies an internal ML-DSA signature (FIPS 204 Algorithm 8, no domain/context prefix).
                pub fn verify_internal(
                    &self,
                    msg: &[u8],
                    sig: &[u8; SIG_LEN],
                ) -> Result<(), MlDsaError> {
                    let mut tr = [0u8; 64];
                    Shake256::xof(&self.bytes, &mut tr);
                    let mu = compute_mu(&tr, msg, None);
                    verify_mu_impl::<$param, $l>(&self.bytes, &mu, sig)
                }

                /// Verifies an external-μ ML-DSA signature given precomputed `μ = H(tr || M', 64)`.
                pub fn verify_external_mu(
                    &self,
                    mu: &[u8; 64],
                    sig: &[u8; SIG_LEN],
                ) -> Result<(), MlDsaError> {
                    verify_mu_impl::<$param, $l>(&self.bytes, mu, sig)
                }
            }

            /// ML-DSA signing (secret) key. Wiped on drop.
            pub struct SigningKey {
                bytes: [u8; SK_LEN],
            }

            impl core::fmt::Debug for SigningKey {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.debug_struct("SigningKey").finish_non_exhaustive()
                }
            }

            impl Drop for SigningKey {
                fn drop(&mut self) {
                    zeroize(&mut self.bytes);
                }
            }

            impl SigningKey {
                /// Wraps a raw encoded signing key.
                pub const fn from_bytes(bytes: [u8; SK_LEN]) -> Self {
                    Self { bytes }
                }

                /// Parses a signing key from a byte slice.
                pub fn from_slice(slice: &[u8]) -> Result<Self, MlDsaError> {
                    let bytes: [u8; SK_LEN] =
                        slice.try_into().map_err(|_| MlDsaError::InvalidLength)?;
                    Ok(Self { bytes })
                }

                /// Returns the encoded signing key bytes.
                pub const fn as_bytes(&self) -> &[u8; SK_LEN] {
                    &self.bytes
                }

                /// Deterministic pure ML-DSA signing (`rnd = 0^32`, FIPS 204 Algorithm 2).
                pub fn sign_deterministic(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                ) -> Result<[u8; SIG_LEN], MlDsaError> {
                    self.sign_hedged(msg, ctx, &[0u8; RND_LEN])
                }

                /// Hedged pure ML-DSA signing with caller-supplied 32-byte `rnd` (FIPS 204 Algorithm 2).
                pub fn sign_hedged(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    rnd: &[u8; RND_LEN],
                ) -> Result<[u8; SIG_LEN], MlDsaError> {
                    let mut sig = [0u8; SIG_LEN];
                    self.sign_hedged_into(msg, ctx, rnd, &mut sig)?;
                    Ok(sig)
                }

                /// Hedged pure ML-DSA signing writing directly into `sig_out`.
                pub fn sign_hedged_into(
                    &self,
                    msg: &[u8],
                    ctx: &[u8],
                    rnd: &[u8; RND_LEN],
                    sig_out: &mut [u8; SIG_LEN],
                ) -> Result<(), MlDsaError> {
                    if ctx.len() > MAX_CTX_LEN {
                        return Err(MlDsaError::ContextTooLong);
                    }
                    let mut tr = [0u8; 64];
                    tr.copy_from_slice(&self.bytes[64..128]);
                    let mu = compute_mu(&tr, msg, Some(ctx));
                    sign_mu_impl::<$param>(&self.bytes, &mu, rnd, sig_out);
                    Ok(())
                }

                /// Internal ML-DSA signing (FIPS 204 Algorithm 7, no domain/context prefix).
                pub fn sign_internal(
                    &self,
                    msg: &[u8],
                    rnd: &[u8; RND_LEN],
                    sig_out: &mut [u8; SIG_LEN],
                ) {
                    let mut tr = [0u8; 64];
                    tr.copy_from_slice(&self.bytes[64..128]);
                    let mu = compute_mu(&tr, msg, None);
                    sign_mu_impl::<$param>(&self.bytes, &mu, rnd, sig_out);
                }

                /// External-μ ML-DSA signing given precomputed `μ = H(tr || M', 64)`.
                pub fn sign_external_mu(
                    &self,
                    mu: &[u8; 64],
                    rnd: &[u8; RND_LEN],
                    sig_out: &mut [u8; SIG_LEN],
                ) {
                    sign_mu_impl::<$param>(&self.bytes, mu, rnd, sig_out);
                }
            }

            /// Generates a key pair from a 32-byte seed `ξ` (FIPS 204 Algorithm 1 / Algorithm 6).
            pub fn keygen(seed: &[u8; SEED_LEN]) -> (VerifyingKey, SigningKey) {
                let mut pk = [0u8; PK_LEN];
                let mut sk = [0u8; SK_LEN];
                keygen_impl::<$param>(seed, &mut pk, &mut sk);
                (VerifyingKey { bytes: pk }, SigningKey { bytes: sk })
            }

            /// Generates a key pair directly into caller-provided buffers (avoids extra stack copies).
            pub fn keygen_into(
                seed: &[u8; SEED_LEN],
                pk_out: &mut [u8; PK_LEN],
                sk_out: &mut [u8; SK_LEN],
            ) {
                keygen_impl::<$param>(seed, pk_out, sk_out);
            }

            /// Verifies a raw pure ML-DSA signature over `msg` and `ctx` without copying the key.
            pub fn verify(
                pk: &[u8; PK_LEN],
                msg: &[u8],
                ctx: &[u8],
                sig: &[u8; SIG_LEN],
            ) -> Result<(), MlDsaError> {
                if ctx.len() > MAX_CTX_LEN {
                    return Err(MlDsaError::ContextTooLong);
                }
                let mut tr = [0u8; 64];
                Shake256::xof(pk, &mut tr);
                let mu = compute_mu(&tr, msg, Some(ctx));
                verify_mu_impl::<$param, $l>(pk, &mu, sig)
            }
        }
    };
}

define_param_module!(
    dsa44,
    "ML-DSA-44 (FIPS 204, NIST category 2): pk 1 312 B, sk 2 560 B, sig 2 420 B.",
    P44,
    4,
    1312,
    2560,
    2420
);

define_param_module!(
    dsa65,
    "ML-DSA-65 (FIPS 204, NIST category 3): pk 1 952 B, sk 4 032 B, sig 3 309 B.",
    P65,
    5,
    1952,
    4032,
    3309
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompose_matches_spec_for_all_q() {
        // Exhaustively verify constant-time division-free decompose() against the exact
        // FIPS 204 Algorithm 36 mathematical definition for every r in 0..Q.
        for &(gamma2_is_88, gamma2) in &[(true, 95_232i32), (false, 261_888i32)] {
            let two_g2 = 2 * gamma2;
            for r in 0..Q {
                let (r1, r0) = decompose(r, gamma2_is_88);
                // Spec: r0 = r mod± (2*gamma2), except when r - r0 == q - 1 => r1 = 0, r0 -= 1.
                let mut rem = r % two_g2;
                if rem > gamma2 {
                    rem -= two_g2;
                }
                let (exp_r1, exp_r0) = if r - rem == Q - 1 {
                    (0, rem - 1)
                } else {
                    ((r - rem) / two_g2, rem)
                };
                assert_eq!((r1, r0), (exp_r1, exp_r0), "gamma2={gamma2} r={r}");
            }
        }
    }

    #[test]
    fn ntt_inv_ntt_roundtrip_and_mul() {
        let mut a = Poly::zero();
        let mut b = Poly::zero();
        for i in 0..N {
            a.c[i] = ((i as i32) * 12345 - 500_000) % Q;
            b.c[i] = ((i as i32) * 6789 + 123_456) % Q;
        }
        // Schoolbook product mod (X^256 + 1, q).
        let mut expected = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let prod = (a.c[i] as i64) * (b.c[j] as i64);
                if i + j < N {
                    expected[i + j] += prod;
                } else {
                    expected[i + j - N] -= prod;
                }
            }
        }

        let mut a_hat = a.clone();
        let mut b_hat = b.clone();
        a_hat.ntt();
        b_hat.ntt();
        let mut prod = Poly::pointwise_mul(&a_hat, &b_hat);
        prod.inv_ntt();

        for i in 0..N {
            let got = freeze(prod.c[i]);
            let exp = ((expected[i] % Q as i64) + Q as i64) % Q as i64;
            assert_eq!(got, exp as i32, "coeff {i}");
        }
    }

    #[test]
    fn dsa44_and_dsa65_roundtrip() {
        let seed = [0x42u8; SEED_LEN];
        let rnd = [0x99u8; RND_LEN];

        let (vk44, sk44) = dsa44::keygen(&seed);
        let sig44 = sk44.sign_deterministic(b"hello kin", b"ctx").unwrap();
        vk44.verify(b"hello kin", b"ctx", &sig44).unwrap();
        assert!(vk44.verify(b"hello kin", b"bad", &sig44).is_err());
        let sig44h = sk44.sign_hedged(b"hello kin", b"", &rnd).unwrap();
        vk44.verify(b"hello kin", b"", &sig44h).unwrap();

        let (vk65, sk65) = dsa65::keygen(&seed);
        let sig65 = sk65.sign_deterministic(b"hello kin", b"ctx").unwrap();
        vk65.verify(b"hello kin", b"ctx", &sig65).unwrap();
        assert!(vk65.verify(b"wrong msg", b"ctx", &sig65).is_err());
        let sig65h = sk65.sign_hedged(b"hello kin", b"", &rnd).unwrap();
        vk65.verify(b"hello kin", b"", &sig65h).unwrap();
    }
}
