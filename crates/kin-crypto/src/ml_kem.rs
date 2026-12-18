//! ML-KEM-768 key encapsulation mechanism, as specified in FIPS 203.
//!
//! Parameters (FIPS 203 Table 2, ML-KEM-768): `k = 3`, `n = 256`, `q = 3329`, `eta1 = 2`,
//! `eta2 = 2`, `du = 10`, `dv = 4`.
//!
//! - Encapsulation (public) key: 1184 bytes ([`EK_LEN`])
//! - Decapsulation (secret) key: 2400 bytes ([`DK_LEN`])
//! - Ciphertext: 1088 bytes ([`CT_LEN`])
//! - Shared secret: 32 bytes ([`SS_LEN`])
//!
//! # Determinism (no RNG)
//!
//! This crate has no RNG dependency. Callers supply 32-byte random seeds:
//! - [`keygen`] takes `(d, z)` (64 bytes of randomness; see also [`keygen_from_seed`]).
//! - [`EncapsulationKey::encapsulate`] takes a 32-byte random `m`.
//!
//! # Constant time and stack use
//!
//! Every secret-dependent operation (CBD sampling, NTT/InvNTT, Barrett/Montgomery arithmetic,
//! division-free `compress`/`decompress`, key validation hash comparison, and decapsulation's
//! ciphertext comparison and implicit-rejection selection) is constant time, with no secret
//! branches, no secret-indexed memory accesses, no hardware division, and no 32×32→64 multiplies
//! (builds cleanly for `thumbv6m-none-eabi`).
//!
//! To keep stack usage moderate without heap allocation, the 3×3 public matrix `A_hat` is
//! streamed one 512-byte polynomial at a time instead of materializing all 9 polynomials (4.5 KiB)
//! on the stack. Temporary secret buffers and [`DecapsulationKey`] are wiped on drop.

use core::fmt;

use crate::sha3::{Sha3_256, Sha3_512, Shake128, Shake256};
use crate::util::{ct_eq, zeroize};

/// Module rank `k` for ML-KEM-768.
const K: usize = 3;
/// Polynomial degree `n`.
const N: usize = 256;
/// Field modulus `q = 3329`.
const Q: i16 = 3329;
/// `q^{-1} mod 2^16` as a signed 16-bit integer (`-3327 * 3329 ≡ 1 mod 65536`).
const QINV: i16 = -3327;
/// `128^{-1} * R^2 mod q` where `R = 2^16 mod q = 2285`.
const INV_NTT_F: i16 = 1441;
/// `R^2 mod q` for converting `basemul` outputs from `R^{-1}` scale to normal scale.
const MONT_R2: i16 = 1353;

/// Encapsulation (public) key length in bytes (FIPS 203 ML-KEM-768).
pub const EK_LEN: usize = 384 * K + 32; // 1184
/// Decapsulation (secret) key length in bytes (FIPS 203 ML-KEM-768).
pub const DK_LEN: usize = 768 * K + 96; // 2400
/// Ciphertext length in bytes (FIPS 203 ML-KEM-768).
pub const CT_LEN: usize = 32 * (10 * K + 4); // 1088
/// Shared secret length in bytes.
pub const SS_LEN: usize = 32;
/// Key generation seed length in bytes (`d || z`).
pub const SEED_LEN: usize = 64;
/// Encapsulation randomness length in bytes (`m`).
pub const RAND_LEN: usize = 32;

/// `17^{BitRev7(i)} * R mod q` in centered `(-q/2, q/2)` representation for `i in 0..128`.
const ZETAS: [i16; 128] = [
    -1044, -758, -359, -1517, 1493, 1422, 287, 202, -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130, -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544, 516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951, -398, 961, -1508, -725, 448, -1065, 677, -1275,
    -1103, 430, 555, 843, -1251, 871, 1550, 105, 422, 587, 177, -235, -291, -460, 1574, 1653, -246,
    778, 1159, -147, -777, 1483, -602, 1119, -1590, 644, -872, 349, 418, 329, -156, -75, 817, 1097,
    603, 610, 1322, -1285, -1465, 384, -1215, -136, 1218, -1335, -874, 220, -1187, -1659, -1185,
    -1530, -1278, 794, -1510, -854, -870, 478, -108, -308, 996, 991, 958, -1460, 1522, 1628,
];

/// A malformed ML-KEM-768 key encoding failed FIPS 203 §7.2 / §7.3 validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlKemError;

impl fmt::Display for MlKemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid ML-KEM-768 key encoding")
    }
}

/// Validated ML-KEM-768 encapsulation (public) key (1184 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct EncapsulationKey([u8; EK_LEN]);

impl fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncapsulationKey").finish_non_exhaustive()
    }
}

/// Validated ML-KEM-768 decapsulation (secret) key (2400 bytes).
///
/// Wiped on drop; `Debug` prints nothing secret.
pub struct DecapsulationKey([u8; DK_LEN]);

impl fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecapsulationKey").finish_non_exhaustive()
    }
}

impl Drop for DecapsulationKey {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

type Poly = [i16; N];

fn zeroize_poly(p: &mut Poly) {
    for c in p.iter_mut() {
        *c = 0;
    }
    core::hint::black_box(p);
}

fn zeroize_polyvec(v: &mut [Poly; K]) {
    for p in v.iter_mut() {
        zeroize_poly(p);
    }
}

// ============================================================================
// Constant-time modular arithmetic
// ============================================================================

/// Montgomery reduction: returns `a * R^{-1} mod q` in `(-q, q)` for `|a| < q * 2^15`.
#[inline(always)]
fn montgomery_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV);
    ((a - i32::from(t) * i32::from(Q)) >> 16) as i16
}

/// Multiplication followed by Montgomery reduction: `a * b * R^{-1} mod q`.
#[inline(always)]
fn fqmul(a: i16, b: i16) -> i16 {
    montgomery_reduce(i32::from(a) * i32::from(b))
}

/// Barrett reduction: returns `r ≡ a (mod q)` in `[-1664, 1664]` for any `i16`.
#[inline(always)]
fn barrett_reduce(a: i16) -> i16 {
    let t = ((20159i32 * i32::from(a) + (1 << 25)) >> 26) as i16;
    a - t * Q
}

/// Reduces any `i16` into canonical `[0, q)` in constant time.
#[inline(always)]
fn to_canonical(a: i16) -> u16 {
    let mut r = barrett_reduce(a);
    r += (r >> 15) & Q;
    r as u16
}

// ============================================================================
// NTT, InvNTT, and base-case multiplication (FIPS 203 §4.3)
// ============================================================================

/// Forward NTT in place (FIPS 203 Algorithm 9). Preserves scale (1×).
fn ntt(r: &mut Poly) {
    let mut k = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[k];
            k += 1;
            for j in start..start + len {
                let t = fqmul(zeta, r[j + len]);
                r[j + len] = r[j] - t;
                r[j] += t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    for c in r.iter_mut() {
        *c = barrett_reduce(*c);
    }
}

/// Inverse NTT in place (FIPS 203 Algorithm 10), scaling by `128^{-1} * R^2 mod q` so a product
/// coming from `basemul_acc` (which carries `R^{-1}`) lands back at normal (1×) scale.
fn inv_ntt_tomont(r: &mut Poly) {
    let mut k = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[k];
            k -= 1;
            for j in start..start + len {
                let t = r[j];
                r[j] = barrett_reduce(t + r[j + len]);
                r[j + len] = fqmul(zeta, r[j + len] - t);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in r.iter_mut() {
        *c = fqmul(*c, INV_NTT_F);
    }
}

/// Base-case multiplication of degree-1 polynomials modulo `X^2 - zeta` (FIPS 203 Algorithm 12).
/// Output carries factor `R^{-1}`.
#[inline(always)]
fn basemul(a0: i16, a1: i16, b0: i16, b1: i16, zeta: i16) -> (i16, i16) {
    let r0 = fqmul(fqmul(a1, b1), zeta) + fqmul(a0, b0);
    let r1 = fqmul(a0, b1) + fqmul(a1, b0);
    (r0, r1)
}

/// Accumulates `acc += a * b` in the NTT domain (output carries factor `R^{-1}`).
fn poly_basemul_acc(acc: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..64 {
        let zeta = ZETAS[64 + i];
        let j0 = 4 * i;
        let (r0, r1) = basemul(a[j0], a[j0 + 1], b[j0], b[j0 + 1], zeta);
        acc[j0] += r0;
        acc[j0 + 1] += r1;

        let j1 = j0 + 2;
        let (r2, r3) = basemul(a[j1], a[j1 + 1], b[j1], b[j1 + 1], -zeta);
        acc[j1] += r2;
        acc[j1 + 1] += r3;
    }
}

/// Converts a polynomial from `R^{-1}` scale to normal scale (`* R^2 * R^{-1}`).
fn poly_from_rinv(p: &mut Poly) {
    for c in p.iter_mut() {
        *c = fqmul(*c, MONT_R2);
    }
}

// ============================================================================
// Sampling (FIPS 203 §4.2.2)
// ============================================================================

/// `SampleNTT(XOF(rho, col, row))` (FIPS 203 Algorithm 7).
/// Note: `rho` is public (part of `ek`), so rejection sampling depends only on public bytes.
fn sample_ntt(rho: &[u8; 32], col: u8, row: u8, out: &mut Poly) {
    let mut xof = Shake128::new();
    xof.update(rho);
    xof.update(&[col, row]);
    let mut reader = xof.finalize_xof();

    // 24 bytes = 3 aligned u64 lanes = 8 triples, avoiding a 168-byte copy buffer on stack.
    let mut buf = [0u8; 24];
    let mut j = 0usize;
    while j < N {
        reader.read(&mut buf);
        for chunk in buf.as_chunks::<3>().0 {
            let d1 = u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0f) << 8);
            let d2 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
            if d1 < Q as u16 {
                out[j] = d1 as i16;
                j += 1;
                if j == N {
                    break;
                }
            }
            if d2 < Q as u16 {
                out[j] = d2 as i16;
                j += 1;
                if j == N {
                    break;
                }
            }
        }
    }
}

/// `SamplePolyCBD_2(PRF_2(sigma, nonce))` (FIPS 203 Algorithm 8, `eta = 2`).
fn sample_poly_cbd2(sigma: &[u8; 32], nonce: u8, out: &mut Poly) {
    let mut prf_in = [0u8; 33];
    prf_in[..32].copy_from_slice(sigma);
    prf_in[32] = nonce;
    let mut buf = [0u8; 128];
    Shake256::xof(&prf_in, &mut buf);
    zeroize(&mut prf_in);

    for (i, &b) in buf.iter().enumerate() {
        let a0 = i16::from((b & 1) + ((b >> 1) & 1));
        let b0 = i16::from(((b >> 2) & 1) + ((b >> 3) & 1));
        out[2 * i] = a0 - b0;

        let a1 = i16::from(((b >> 4) & 1) + ((b >> 5) & 1));
        let b1 = i16::from(((b >> 6) & 1) + ((b >> 7) & 1));
        out[2 * i + 1] = a1 - b1;
    }
    zeroize(&mut buf);
}

// ============================================================================
// Constant-time compression, decompression, and byte encodings (FIPS 203 §4.2.1)
// ============================================================================

/// Constant-time `Compress_1(x)` for `x in [0, q)` (no division).
#[inline(always)]
fn compress_1(x: u16) -> u8 {
    ((((u32::from(x) << 1) + 1664) * 20159) >> 26) as u8 & 1
}

/// Constant-time `Compress_4(x)` for `x in [0, q)` (no division).
#[inline(always)]
fn compress_4(x: u16) -> u8 {
    ((((u32::from(x) << 4) + 1664) * 20159) >> 26) as u8 & 0x0f
}

/// Constant-time `Compress_10(x)` for `x in [0, q)` using pure `u32` (no division, no 64-bit mul).
#[inline(always)]
fn compress_10(x: u16) -> u16 {
    let n = (u32::from(x) << 10) + 1664;
    let mut q = (n * 629) >> 21;
    let mut r = n - q * (Q as u32);
    for _ in 0..2 {
        let (r_sub, borrow) = r.overflowing_sub(Q as u32);
        let ge = u32::from(!borrow);
        let mask = 0u32.wrapping_sub(ge);
        q += ge;
        r = (r & !mask) | (r_sub & mask);
    }
    (q & 0x3ff) as u16
}

/// `Decompress_1(y)`: `0 -> 0`, `1 -> 1665` (branchless).
#[inline(always)]
fn decompress_1(y: u8) -> i16 {
    (0i16.wrapping_sub(i16::from(y & 1))) & 1665
}

/// `Decompress_4(y)` for `y in 0..16`.
#[inline(always)]
fn decompress_4(y: u8) -> i16 {
    ((u32::from(y & 0x0f) * (Q as u32) + 8) >> 4) as i16
}

/// `Decompress_10(y)` for `y in 0..1024`.
#[inline(always)]
fn decompress_10(y: u16) -> i16 {
    ((u32::from(y & 0x3ff) * (Q as u32) + 512) >> 10) as i16
}

/// `ByteEncode_12`: packs 256 canonical `[0, q)` coefficients into 384 bytes.
fn encode_12(p: &Poly, out: &mut [u8; 384]) {
    for (i, dst) in out.as_chunks_mut::<3>().0.iter_mut().enumerate() {
        let c0 = to_canonical(p[2 * i]);
        let c1 = to_canonical(p[2 * i + 1]);
        dst[0] = c0 as u8;
        dst[1] = ((c0 >> 8) | ((c1 & 0x0f) << 4)) as u8;
        dst[2] = (c1 >> 4) as u8;
    }
}

/// `ByteDecode_12`: unpacks 384 bytes into 256 12-bit integers.
fn decode_12(src: &[u8; 384], out: &mut Poly) {
    for (i, chunk) in src.as_chunks::<3>().0.iter().enumerate() {
        let c0 = u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0f) << 8);
        let c1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        out[2 * i] = c0 as i16;
        out[2 * i + 1] = c1 as i16;
    }
}

/// Checks in constant time that every 12-bit integer in a `384 * K`-byte encoded vector is `< q`.
fn check_modulus_vec(bytes: &[u8; 384 * K]) -> bool {
    let mut bad = 0u16;
    for chunk in bytes.as_chunks::<3>().0 {
        let c0 = u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0f) << 8);
        let c1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        // If `c >= Q`, `(c - Q)` does not borrow -> bit 15 is 0; if `c < Q`, bit 15 is 1.
        bad |= !c0.wrapping_sub(Q as u16) & 0x8000;
        bad |= !c1.wrapping_sub(Q as u16) & 0x8000;
    }
    core::hint::black_box(bad) == 0
}

/// Compresses (`d = 10`) and packs 256 coefficients into 320 bytes (`ByteEncode_10(Compress_10)`).
fn compress_encode_10(p: &Poly, out: &mut [u8; 320]) {
    for (i, dst) in out.as_chunks_mut::<5>().0.iter_mut().enumerate() {
        let t0 = compress_10(to_canonical(p[4 * i]));
        let t1 = compress_10(to_canonical(p[4 * i + 1]));
        let t2 = compress_10(to_canonical(p[4 * i + 2]));
        let t3 = compress_10(to_canonical(p[4 * i + 3]));
        dst[0] = t0 as u8;
        dst[1] = ((t0 >> 8) | (t1 << 2)) as u8;
        dst[2] = ((t1 >> 6) | (t2 << 4)) as u8;
        dst[3] = ((t2 >> 4) | (t3 << 6)) as u8;
        dst[4] = (t3 >> 2) as u8;
    }
}

/// Unpacks 320 bytes and decompresses (`d = 10`) into 256 coefficients.
fn decode_decompress_10(src: &[u8; 320], out: &mut Poly) {
    for (i, c) in src.as_chunks::<5>().0.iter().enumerate() {
        let t0 = u16::from(c[0]) | ((u16::from(c[1]) & 0x03) << 8);
        let t1 = (u16::from(c[1]) >> 2) | ((u16::from(c[2]) & 0x0f) << 6);
        let t2 = (u16::from(c[2]) >> 4) | ((u16::from(c[3]) & 0x3f) << 4);
        let t3 = (u16::from(c[3]) >> 6) | (u16::from(c[4]) << 2);
        out[4 * i] = decompress_10(t0);
        out[4 * i + 1] = decompress_10(t1);
        out[4 * i + 2] = decompress_10(t2);
        out[4 * i + 3] = decompress_10(t3);
    }
}

/// Compresses (`d = 4`) and packs 256 coefficients into 128 bytes (`ByteEncode_4(Compress_4)`).
fn compress_encode_4(p: &Poly, out: &mut [u8; 128]) {
    for (i, dst) in out.iter_mut().enumerate() {
        let t0 = compress_4(to_canonical(p[2 * i]));
        let t1 = compress_4(to_canonical(p[2 * i + 1]));
        *dst = t0 | (t1 << 4);
    }
}

/// Unpacks 128 bytes and decompresses (`d = 4`) into 256 coefficients.
fn decode_decompress_4(src: &[u8; 128], out: &mut Poly) {
    for (i, &b) in src.iter().enumerate() {
        out[2 * i] = decompress_4(b & 0x0f);
        out[2 * i + 1] = decompress_4(b >> 4);
    }
}

/// Compresses (`d = 1`) and packs 256 coefficients into 32 message bytes.
fn compress_encode_1(p: &Poly) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, dst) in out.iter_mut().enumerate() {
        let mut byte = 0u8;
        for bit in 0..8 {
            byte |= compress_1(to_canonical(p[8 * i + bit])) << bit;
        }
        *dst = byte;
    }
    out
}

/// Decodes and decompresses (`d = 1`) 32 message bytes into 256 coefficients (`0` or `1665`).
fn decode_decompress_1(m: &[u8; 32], out: &mut Poly) {
    for (i, &b) in m.iter().enumerate() {
        for bit in 0..8 {
            out[8 * i + bit] = decompress_1((b >> bit) & 1);
        }
    }
}

// ============================================================================
// K-PKE (FIPS 203 §5, Algorithms 13–15), streaming A_hat one polynomial at a time
// ============================================================================

/// `K-PKE.KeyGen(d)` (FIPS 203 Algorithm 13).
/// Writes `ek_pke` (1184 B) and `dk_pke` (1152 B).
#[inline(never)]
fn kpke_keygen(d: &[u8; 32], ek_pke: &mut [u8; EK_LEN], dk_pke: &mut [u8; 384 * K]) {
    // (rho, sigma) = G(d || k) (FIPS 203 Algorithm 13 line 1).
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d);
    g_in[32] = K as u8;
    let mut g_out = Sha3_512::digest(&g_in);
    zeroize(&mut g_in);

    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g_out[..32]);
    sigma.copy_from_slice(&g_out[32..]);
    zeroize(&mut g_out);

    // Sample secret vector s_hat and encode it into dk_pke.
    let mut s_hat: [Poly; K] = [[0i16; N]; K];
    for (i, s_i) in s_hat.iter_mut().enumerate() {
        sample_poly_cbd2(&sigma, i as u8, s_i);
        ntt(s_i);
        let dst: &mut [u8; 384] = (&mut dk_pke[384 * i..384 * (i + 1)]).try_into().unwrap();
        encode_12(s_i, dst);
    }

    // Stream A_hat one polynomial at a time to compute t_hat = A_hat * s_hat + e_hat.
    let mut acc: Poly = [0i16; N];
    let mut tmp: Poly = [0i16; N];
    for i in 0..K {
        acc.fill(0);
        for (j, s_j) in s_hat.iter().enumerate() {
            sample_ntt(&rho, j as u8, i as u8, &mut tmp);
            poly_basemul_acc(&mut acc, &tmp, s_j);
        }
        poly_from_rinv(&mut acc);

        // Reuse `tmp` for e_hat[i].
        sample_poly_cbd2(&sigma, (K + i) as u8, &mut tmp);
        ntt(&mut tmp);
        for (a, &e) in acc.iter_mut().zip(tmp.iter()) {
            *a += e;
        }
        let dst: &mut [u8; 384] = (&mut ek_pke[384 * i..384 * (i + 1)]).try_into().unwrap();
        encode_12(&acc, dst);
    }
    ek_pke[384 * K..].copy_from_slice(&rho);

    zeroize(&mut sigma);
    zeroize_polyvec(&mut s_hat);
    zeroize_poly(&mut acc);
    zeroize_poly(&mut tmp);
}

/// `K-PKE.Encrypt(ek_pke, m, r)` (FIPS 203 Algorithm 14).
#[inline(never)]
fn kpke_encrypt(ek_pke: &[u8; EK_LEN], m: &[u8; 32], r: &[u8; 32], ct: &mut [u8; CT_LEN]) {
    let rho: &[u8; 32] = ek_pke[384 * K..].try_into().unwrap();

    // Sample r_hat (nonces 0, 1, 2).
    let mut r_hat: [Poly; K] = [[0i16; N]; K];
    for (i, r_i) in r_hat.iter_mut().enumerate() {
        sample_poly_cbd2(r, i as u8, r_i);
        ntt(r_i);
    }

    let mut acc: Poly = [0i16; N];
    let mut tmp: Poly = [0i16; N];

    // u[i] = InvNTT(sum_j A_hat[j][i] * r_hat[j]) + e1[i]  (transposed matrix A_hat^T).
    for i in 0..K {
        acc.fill(0);
        for (j, r_j) in r_hat.iter().enumerate() {
            sample_ntt(rho, i as u8, j as u8, &mut tmp);
            poly_basemul_acc(&mut acc, &tmp, r_j);
        }
        inv_ntt_tomont(&mut acc);

        // e1[i] uses nonces K, K+1, K+2.
        sample_poly_cbd2(r, (K + i) as u8, &mut tmp);
        for (a, &e) in acc.iter_mut().zip(tmp.iter()) {
            *a += e;
        }
        let dst: &mut [u8; 320] = (&mut ct[320 * i..320 * (i + 1)]).try_into().unwrap();
        compress_encode_10(&acc, dst);
    }

    // v = InvNTT(t_hat^T * r_hat) + e2 + Decompress_1(m).
    acc.fill(0);
    for (j, r_j) in r_hat.iter().enumerate() {
        let src: &[u8; 384] = ek_pke[384 * j..384 * (j + 1)].try_into().unwrap();
        decode_12(src, &mut tmp);
        poly_basemul_acc(&mut acc, &tmp, r_j);
    }
    inv_ntt_tomont(&mut acc);

    // e2 uses nonce 2*K = 6.
    sample_poly_cbd2(r, (2 * K) as u8, &mut tmp);
    for (a, &e) in acc.iter_mut().zip(tmp.iter()) {
        *a += e;
    }
    decode_decompress_1(m, &mut tmp);
    for (a, &mu) in acc.iter_mut().zip(tmp.iter()) {
        *a += mu;
    }
    let v_dst: &mut [u8; 128] = (&mut ct[320 * K..]).try_into().unwrap();
    compress_encode_4(&acc, v_dst);

    zeroize_polyvec(&mut r_hat);
    zeroize_poly(&mut acc);
    zeroize_poly(&mut tmp);
}

/// `K-PKE.Decrypt(dk_pke, ct)` (FIPS 203 Algorithm 15).
#[inline(never)]
fn kpke_decrypt(dk_pke: &[u8; 384 * K], ct: &[u8; CT_LEN]) -> [u8; 32] {
    let mut acc: Poly = [0i16; N];
    let mut u_j: Poly = [0i16; N];
    let mut s_j: Poly = [0i16; N];

    // acc = s_hat^T * NTT(u), streamed one coordinate at a time.
    for j in 0..K {
        let u_src: &[u8; 320] = ct[320 * j..320 * (j + 1)].try_into().unwrap();
        decode_decompress_10(u_src, &mut u_j);
        ntt(&mut u_j);
        let s_src: &[u8; 384] = dk_pke[384 * j..384 * (j + 1)].try_into().unwrap();
        decode_12(s_src, &mut s_j);
        poly_basemul_acc(&mut acc, &s_j, &u_j);
    }
    inv_ntt_tomont(&mut acc);

    // w = v - InvNTT(s_hat^T * NTT(u)).
    let v_src: &[u8; 128] = ct[320 * K..].try_into().unwrap();
    decode_decompress_4(v_src, &mut u_j);
    for (v_c, &su_c) in u_j.iter_mut().zip(acc.iter()) {
        *v_c -= su_c;
    }
    let m = compress_encode_1(&u_j);

    zeroize_poly(&mut acc);
    zeroize_poly(&mut u_j);
    zeroize_poly(&mut s_j);
    m
}

// ============================================================================
// ML-KEM-768 public API (FIPS 203 §6–§7, Algorithms 16–21)
// ============================================================================

/// Constant-time comparison returning `0x00` if `a == b`, or `0xff` if `a != b`.
fn ct_neq_mask(a: &[u8], b: &[u8]) -> u8 {
    debug_assert_eq!(a.len(), b.len());
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    let d = core::hint::black_box(diff);
    let eq_mask = (u16::from(d).wrapping_sub(1) >> 8) as u8;
    !eq_mask
}

/// Generates an ML-KEM-768 key pair from caller-supplied 32-byte random seeds `d` and `z`
/// (FIPS 203 Algorithm 16, `ML-KEM.KeyGen_internal`).
pub fn keygen(d: &[u8; 32], z: &[u8; 32]) -> (EncapsulationKey, DecapsulationKey) {
    let mut dk = [0u8; DK_LEN];

    let (dk_pke_slice, rest) = dk.split_at_mut(384 * K);
    let (ek_slice, tail) = rest.split_at_mut(EK_LEN);
    let dk_pke: &mut [u8; 384 * K] = dk_pke_slice.try_into().unwrap();
    let ek_in_dk: &mut [u8; EK_LEN] = ek_slice.try_into().unwrap();

    kpke_keygen(d, ek_in_dk, dk_pke);

    let h_ek = Sha3_256::digest(ek_in_dk);
    tail[..32].copy_from_slice(&h_ek);
    tail[32..].copy_from_slice(z);

    let mut ek = [0u8; EK_LEN];
    ek.copy_from_slice(ek_in_dk);
    (EncapsulationKey(ek), DecapsulationKey(dk))
}

/// Convenience wrapper over [`keygen`] taking a 64-byte seed `d || z`.
pub fn keygen_from_seed(seed: &[u8; SEED_LEN]) -> (EncapsulationKey, DecapsulationKey) {
    let d: &[u8; 32] = seed[..32].try_into().unwrap();
    let z: &[u8; 32] = seed[32..].try_into().unwrap();
    keygen(d, z)
}

impl EncapsulationKey {
    /// Parses and validates an ML-KEM-768 encapsulation key per FIPS 203 §7.2 (modulus check:
    /// every 12-bit coefficient must be `< 3329`).
    pub fn from_bytes(bytes: &[u8; EK_LEN]) -> Result<Self, MlKemError> {
        let coeffs: &[u8; 384 * K] = bytes[..384 * K].try_into().unwrap();
        if !check_modulus_vec(coeffs) {
            return Err(MlKemError);
        }
        Ok(Self(*bytes))
    }

    /// Returns the 1184-byte FIPS 203 encoding of the encapsulation key.
    pub fn as_bytes(&self) -> &[u8; EK_LEN] {
        &self.0
    }

    /// Encapsulates a fresh 32-byte shared secret to this public key using caller-supplied
    /// 32-byte randomness `m` (FIPS 203 Algorithm 17, `ML-KEM.Encaps_internal`).
    ///
    /// Returns `(ciphertext, shared_secret)`.
    pub fn encapsulate(&self, m: &[u8; RAND_LEN]) -> ([u8; CT_LEN], [u8; SS_LEN]) {
        let h_ek = Sha3_256::digest(&self.0);
        let mut g_in = [0u8; 64];
        g_in[..32].copy_from_slice(m);
        g_in[32..].copy_from_slice(&h_ek);
        let mut g_out = Sha3_512::digest(&g_in);
        zeroize(&mut g_in);

        let mut ss = [0u8; SS_LEN];
        let mut r = [0u8; 32];
        ss.copy_from_slice(&g_out[..32]);
        r.copy_from_slice(&g_out[32..]);
        zeroize(&mut g_out);

        let mut ct = [0u8; CT_LEN];
        kpke_encrypt(&self.0, m, &r, &mut ct);
        zeroize(&mut r);

        (ct, ss)
    }
}

impl DecapsulationKey {
    /// Parses and validates an ML-KEM-768 decapsulation key per FIPS 203 §7.3 (checks the
    /// embedded `H(ek)` hash in constant time, and verifies all 12-bit coefficients of both
    /// `s_hat` and `ek` are `< 3329`).
    pub fn from_bytes(bytes: &[u8; DK_LEN]) -> Result<Self, MlKemError> {
        let s_part: &[u8; 384 * K] = bytes[..384 * K].try_into().unwrap();
        let ek_part: &[u8; EK_LEN] = bytes[384 * K..384 * K + EK_LEN].try_into().unwrap();
        let ek_coeffs: &[u8; 384 * K] = ek_part[..384 * K].try_into().unwrap();
        let h_stored = &bytes[384 * K + EK_LEN..384 * K + EK_LEN + 32];

        let h_computed = Sha3_256::digest(ek_part);
        let ok =
            ct_eq(&h_computed, h_stored) & check_modulus_vec(s_part) & check_modulus_vec(ek_coeffs);
        if !ok {
            return Err(MlKemError);
        }
        Ok(Self(*bytes))
    }

    /// Returns the 2400-byte FIPS 203 encoding of the decapsulation key.
    pub fn as_bytes(&self) -> &[u8; DK_LEN] {
        &self.0
    }

    /// Extracts the corresponding validated encapsulation key.
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        let mut ek = [0u8; EK_LEN];
        ek.copy_from_slice(&self.0[384 * K..384 * K + EK_LEN]);
        EncapsulationKey(ek)
    }

    /// Decapsulates `ct` to recover the 32-byte shared secret (FIPS 203 Algorithm 18,
    /// `ML-KEM.Decaps_internal`).
    ///
    /// Uses constant-time re-encryption comparison and implicit rejection: if `ct` does not match
    /// the re-encrypted ciphertext, returns `SHAKE256(z || ct)` without branching on validity.
    pub fn decapsulate(&self, ct: &[u8; CT_LEN]) -> [u8; SS_LEN] {
        let dk_pke: &[u8; 384 * K] = self.0[..384 * K].try_into().unwrap();
        let ek_pke: &[u8; EK_LEN] = self.0[384 * K..384 * K + EK_LEN].try_into().unwrap();
        let h = &self.0[384 * K + EK_LEN..384 * K + EK_LEN + 32];
        let z = &self.0[384 * K + EK_LEN + 32..];

        // 1. Decrypt candidate message m'.
        let mut m_prime = kpke_decrypt(dk_pke, ct);

        // 2. (K', r') = G(m' || h).
        let mut g_in = [0u8; 64];
        g_in[..32].copy_from_slice(&m_prime);
        g_in[32..].copy_from_slice(h);
        let mut g_out = Sha3_512::digest(&g_in);
        zeroize(&mut g_in);

        let mut k_prime = [0u8; SS_LEN];
        let mut r_prime = [0u8; 32];
        k_prime.copy_from_slice(&g_out[..32]);
        r_prime.copy_from_slice(&g_out[32..]);
        zeroize(&mut g_out);

        // 3. Implicit rejection key K_bar = J(z || ct) = SHAKE256(z || ct, 32).
        let mut j = Shake256::new();
        j.update(z);
        j.update(ct);
        let mut k_bar = [0u8; SS_LEN];
        j.finalize_xof().read(&mut k_bar);

        // 4. Re-encrypt to c' = K-PKE.Encrypt(ek_pke, m', r').
        let mut ct_prime = [0u8; CT_LEN];
        kpke_encrypt(ek_pke, &m_prime, &r_prime, &mut ct_prime);
        zeroize(&mut m_prime);
        zeroize(&mut r_prime);

        // 5. Constant-time comparison and selection: K' if ct == ct_prime else K_bar.
        let reject = ct_neq_mask(ct, &ct_prime);
        zeroize(&mut ct_prime);

        let mut ss = [0u8; SS_LEN];
        for i in 0..SS_LEN {
            ss[i] = k_prime[i] ^ (reject & (k_prime[i] ^ k_bar[i]));
        }
        zeroize(&mut k_prime);
        zeroize(&mut k_bar);
        ss
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntt_invntt_roundtrip() {
        let mut a = [0i16; N];
        for (i, c) in a.iter_mut().enumerate() {
            *c = ((i * 137 + 29) % (Q as usize)) as i16;
        }
        let orig = a;
        ntt(&mut a);
        // `inv_ntt_tomont` multiplies by R, so multiply by `R^{-1}` via `fqmul(..., 1)` first.
        for c in a.iter_mut() {
            *c = fqmul(*c, 1);
        }
        inv_ntt_tomont(&mut a);
        for i in 0..N {
            assert_eq!(to_canonical(a[i]), orig[i] as u16);
        }
    }

    #[test]
    fn compress_exact_all_q() {
        for x in 0..Q as u16 {
            let exact = |d: u32| {
                ((((u32::from(x) << (d + 1)) + Q as u32) / (2 * Q as u32)) & ((1 << d) - 1)) as u16
            };
            assert_eq!(u16::from(compress_1(x)), exact(1), "d=1 x={x}");
            assert_eq!(u16::from(compress_4(x)), exact(4), "d=4 x={x}");
            assert_eq!(compress_10(x), exact(10), "d=10 x={x}");
        }
    }

    #[test]
    fn ct_neq_mask_all_cases() {
        assert_eq!(ct_neq_mask(b"hello", b"hello"), 0x00);
        assert_eq!(ct_neq_mask(b"hello", b"hellp"), 0xff);
        assert_eq!(ct_neq_mask(b"", b""), 0x00);
        for bit in 0..8u8 {
            assert_eq!(ct_neq_mask(&[0], &[1 << bit]), 0xff);
        }
    }
}
