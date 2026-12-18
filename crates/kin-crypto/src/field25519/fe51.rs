//! 64-bit field backend: radix 2^51, five unsigned 64-bit limbs, 128-bit products.
//!
//! Used automatically when `target_pointer_width = "64"` (x86_64, aarch64, ...), where a
//! 64×64→128 multiply is one or two instructions. Five limbs instead of ten means 25 limb
//! products per multiplication instead of 100, which is where the speed-up comes from.
//!
//! # Representation
//!
//! A field element is five limbs `l[0..5]`, each a `u64`, standing for
//!
//! ```text
//! l[0] + l[1]·2^51 + l[2]·2^102 + l[3]·2^153 + l[4]·2^204      (mod p)
//! ```
//!
//! Limbs are unsigned. Every public operation ends with a carry pass ([`weak_reduce`]), so every
//! `Fe` handed out has all limbs below `2^51 + 2^18` ("reduced"). That bound is what all the
//! overflow arguments below start from. Subtraction adds `16·p` first so limbs never go
//! negative. As in the 32-bit backend the value is only defined mod p; [`Fe::to_bytes`] gives
//! the canonical encoding.
//!
//! Multiplication uses the same "wrap-around by 19" trick: a product `a[i]·b[j]` with
//! `i + j ≥ 5` has weight `2^(255 + 51(i+j-5))` ≡ `19·2^(51(i+j-5))`, so it is added to limb
//! `i + j - 5` with `b[j]` pre-multiplied by 19. All limb offsets are whole multiples of 51, so
//! there is no half-bit doubling here.
//!
//! # Constant time
//!
//! Straight-line code: no branches, loop bounds or memory indices depend on limb values.
//! `u64 × u64 → u128` compiles to the plain `mul`/`umulh` instructions on x86_64 and aarch64,
//! which run in constant time. [`Fe::cswap`] / [`Fe::cmov`] use masks.

const MASK51: u64 = (1 << 51) - 1;

/// An element of GF(2^255 - 19) in the 64-bit representation (see the module docs).
#[derive(Clone, Copy)]
pub struct Fe(pub(crate) [u64; 5]);

impl_common!();

/// `a · b` as a full 128-bit product.
#[inline(always)]
fn m(a: u64, b: u64) -> u128 {
    u128::from(a) * u128::from(b)
}

/// Little-endian `u64` from `b[off..off + 8]` (const-friendly).
const fn load8(b: &[u8; 32], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Carries limbs (each below 2^64) back to 51 bits, folding the carry out of limb 4 into limb 0
/// times 19 (2^255 ≡ 19).
///
/// All carries are computed from the input first, so each is below 2^13 and the outputs are
/// below `2^51 + 19·2^13 < 2^51 + 2^18` (limb 0) and `2^51 + 2^13` (others): reduced.
#[inline(always)]
fn weak_reduce(l: [u64; 5]) -> Fe {
    let c = [l[0] >> 51, l[1] >> 51, l[2] >> 51, l[3] >> 51, l[4] >> 51];
    Fe([
        (l[0] & MASK51) + c[4] * 19,
        (l[1] & MASK51) + c[0],
        (l[2] & MASK51) + c[1],
        (l[3] & MASK51) + c[2],
        (l[4] & MASK51) + c[3],
    ])
}

/// Carries five 128-bit column sums (each below 2^115) down to a reduced `Fe`.
///
/// The chained carries stay below 2^64 (the top one is below 2^115 / 2^51 = 2^64 before the
/// ×19; with the column bounds from `mul`/`square`, below 2^58, so ×19 < 2^63 and the sum with
/// limb 0 cannot overflow). A last carry from limb 0 to limb 1 makes limb 0 < 2^51 and leaves
/// limb 1 below 2^51 + 2^13.
#[inline(always)]
fn carry_wide(mut c: [u128; 5]) -> Fe {
    c[1] += c[0] >> 51;
    c[2] += c[1] >> 51;
    c[3] += c[2] >> 51;
    c[4] += c[3] >> 51;
    let top = (c[4] >> 51) as u64;
    let mut l = [
        c[0] as u64 & MASK51,
        c[1] as u64 & MASK51,
        c[2] as u64 & MASK51,
        c[3] as u64 & MASK51,
        c[4] as u64 & MASK51,
    ];
    l[0] += top * 19;
    l[1] += l[0] >> 51;
    l[0] &= MASK51;
    Fe(l)
}

impl Fe {
    /// 0.
    pub const ZERO: Fe = Fe([0; 5]);
    /// 1.
    pub const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    /// Decodes 32 little-endian bytes, **ignoring the top bit** (bit 255), as RFC 7748 §5
    /// requires for u-coordinates and RFC 8032 §5.1.3 for y-coordinates.
    ///
    /// Values in `[p, 2^255)` are accepted and silently reduced mod p. Callers that must reject
    /// non-canonical encodings (Ed25519 point decoding) check `to_bytes(from_bytes(b)) == b`.
    pub const fn from_bytes(b: &[u8; 32]) -> Fe {
        let w0 = load8(b, 0);
        let w1 = load8(b, 8);
        let w2 = load8(b, 16);
        let w3 = load8(b, 24);
        // Limb offsets 0, 51, 102, 153, 204; the mask on limb 4 drops bit 255.
        Fe([
            w0 & MASK51,
            ((w0 >> 51) | (w1 << 13)) & MASK51,
            ((w1 >> 38) | (w2 << 26)) & MASK51,
            ((w2 >> 25) | (w3 << 39)) & MASK51,
            (w3 >> 12) & MASK51,
        ])
    }

    /// Encodes the canonical representative in `[0, p)` as 32 little-endian bytes (top bit 0).
    pub fn to_bytes(&self) -> [u8; 32] {
        // Reduced limbs mean value < (2^51 + 2^18)·(1 + 2^51 + ... + 2^204) < 2^255 + 2^223 < 2p.
        let mut l = weak_reduce(self.0).0;

        // q = floor((value + 19) / 2^255) is 1 if value ≥ p, else 0 (value < 2p). Nested floor
        // divisions by 2^51 compose exactly, so running "+19" through the limbs yields q.
        let mut q = (l[0] + 19) >> 51;
        q = (l[1] + q) >> 51;
        q = (l[2] + q) >> 51;
        q = (l[3] + q) >> 51;
        q = (l[4] + q) >> 51;

        // value - q·p = (value + 19q) - q·2^255 ∈ [0, p): add 19q, carry, and drop the 2^255 bit
        // with the mask on limb 4.
        l[0] += 19 * q;
        l[1] += l[0] >> 51;
        l[0] &= MASK51;
        l[2] += l[1] >> 51;
        l[1] &= MASK51;
        l[3] += l[2] >> 51;
        l[2] &= MASK51;
        l[4] += l[3] >> 51;
        l[3] &= MASK51;
        l[4] &= MASK51;

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&(l[0] | (l[1] << 51)).to_le_bytes());
        out[8..16].copy_from_slice(&((l[1] >> 13) | (l[2] << 38)).to_le_bytes());
        out[16..24].copy_from_slice(&((l[2] >> 26) | (l[3] << 25)).to_le_bytes());
        out[24..32].copy_from_slice(&((l[3] >> 39) | (l[4] << 12)).to_le_bytes());
        out
    }

    /// `self + rhs`.
    pub fn add(&self, rhs: &Fe) -> Fe {
        let (a, b) = (&self.0, &rhs.0);
        weak_reduce([
            a[0] + b[0],
            a[1] + b[1],
            a[2] + b[2],
            a[3] + b[3],
            a[4] + b[4],
        ])
    }

    /// `self - rhs`, computed as `self + 16p - rhs` so that no limb goes negative: the limbs of
    /// 16p are `2^55 - 304` and `2^55 - 16`, above any reduced limb of `rhs`.
    pub fn sub(&self, rhs: &Fe) -> Fe {
        const P16_0: u64 = 16 * ((1 << 51) - 19);
        const P16_N: u64 = 16 * ((1 << 51) - 1);
        let (a, b) = (&self.0, &rhs.0);
        weak_reduce([
            (a[0] + P16_0) - b[0],
            (a[1] + P16_N) - b[1],
            (a[2] + P16_N) - b[2],
            (a[3] + P16_N) - b[3],
            (a[4] + P16_N) - b[4],
        ])
    }

    /// `-self`.
    pub fn neg(&self) -> Fe {
        Fe::ZERO.sub(self)
    }

    /// `self · rhs`.
    ///
    /// Schoolbook on five limbs, 25 products of 64×64→128 bits. Bounds: reduced inputs are below
    /// 2^51.0001, so `19·b` < 2^55.25, each product < 2^106.3 and each column (five products)
    /// < 2^108.6. The top carry is then below 2^57.6 (see `carry_wide`).
    pub fn mul(&self, rhs: &Fe) -> Fe {
        let [a0, a1, a2, a3, a4] = self.0;
        let [b0, b1, b2, b3, b4] = rhs.0;
        let (b1_19, b2_19, b3_19, b4_19) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);
        carry_wide([
            m(a0, b0) + m(a1, b4_19) + m(a2, b3_19) + m(a3, b2_19) + m(a4, b1_19),
            m(a0, b1) + m(a1, b0) + m(a2, b4_19) + m(a3, b3_19) + m(a4, b2_19),
            m(a0, b2) + m(a1, b1) + m(a2, b0) + m(a3, b4_19) + m(a4, b3_19),
            m(a0, b3) + m(a1, b2) + m(a2, b1) + m(a3, b0) + m(a4, b4_19),
            m(a0, b4) + m(a1, b3) + m(a2, b2) + m(a3, b1) + m(a4, b0),
        ])
    }

    /// `self²`: the cross terms `a[i]·a[j]` (i ≠ j) are computed once and doubled, 15 products.
    /// Column bounds are the same as for `mul` (each column is at most five products' worth).
    pub fn square(&self) -> Fe {
        let [a0, a1, a2, a3, a4] = self.0;
        let (a3_19, a4_19) = (a3 * 19, a4 * 19);
        let (d0, d1, d2) = (2 * a0, 2 * a1, 2 * a2);
        carry_wide([
            m(a0, a0) + m(d1, a4_19) + m(d2, a3_19),
            m(d0, a1) + m(d2, a4_19) + m(a3, a3_19),
            m(d0, a2) + m(a1, a1) + m(2 * a3, a4_19),
            m(d0, a3) + m(d1, a2) + m(a4, a4_19),
            m(d0, a4) + m(d1, a3) + m(a2, a2),
        ])
    }

    /// `self · k` for a small constant `k` (|k| < 2^20), e.g. the X25519 constant 121665.
    /// `k` is a public constant, so branching on its sign is fine.
    pub fn mul_small(&self, k: i32) -> Fe {
        let r = {
            let k = u64::from(k.unsigned_abs());
            let a = &self.0;
            carry_wide([m(a[0], k), m(a[1], k), m(a[2], k), m(a[3], k), m(a[4], k)])
        };
        if k < 0 { r.neg() } else { r }
    }

    /// If `choice == 1`, swaps `a` and `b`; if `choice == 0`, leaves them. `choice` must be 0 or
    /// 1. Branch-free: `mask` is all-ones or all-zeros and `a ^ b` is applied under it.
    pub fn cswap(a: &mut Fe, b: &mut Fe, choice: u32) {
        let mask = core::hint::black_box(0u64.wrapping_sub(u64::from(choice)));
        for i in 0..5 {
            let t = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    }

    /// If `choice == 1`, sets `self = src`; if 0, leaves `self`. `choice` must be 0 or 1.
    pub fn cmov(&mut self, src: &Fe, choice: u32) {
        let mask = core::hint::black_box(0u64.wrapping_sub(u64::from(choice)));
        for i in 0..5 {
            self.0[i] ^= mask & (self.0[i] ^ src.0[i]);
        }
    }
}
