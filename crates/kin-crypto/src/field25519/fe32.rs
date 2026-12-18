//! Portable 32-bit field backend: radix 2^25.5, ten signed 32-bit limbs.
//!
//! Used on every target whose pointers are narrower than 64 bits (Cortex-M0+/M4, ...), and
//! compiled for tests everywhere so it can be checked against the 64-bit backend.
//!
//! # Representation
//!
//! A field element is stored as ten signed 32-bit limbs `h[0..10]` and stands for the integer
//!
//! ```text
//! h[0] + h[1]·2^26 + h[2]·2^51 + h[3]·2^77 + h[4]·2^102
//!      + h[5]·2^128 + h[6]·2^153 + h[7]·2^179 + h[8]·2^204 + h[9]·2^230      (mod p)
//! ```
//!
//! Limb `i` starts at bit `ceil(25.5·i)`, so even limbs are 26 bits wide and odd limbs 25 bits
//! wide (5·26 + 5·25 = 255). This is the representation from Bernstein's Curve25519 paper,
//! chosen here because our smallest target (Cortex-M0+) has only a 32×32→32 multiply: every
//! limb product must be a 32×32→64 multiply (a cheap library call), and we never need 128-bit
//! arithmetic. A 64-bit accumulator has room for the ten products that make up one output limb
//! with several bits to spare (see [`Fe::mul`]).
//!
//! Two facts make multiplication cheap:
//!
//! * **Wrap-around by 19.** `2^255 ≡ 19 (mod p)`, so a product term that lands at bit position
//!   255 + k can be moved to position k after multiplying it by 19.
//! * **Half-bit offsets.** Limb `i` sits at `ceil(25.5·i)`. For `f[i]·g[j]` the true weight is
//!   `ceil(25.5i) + ceil(25.5j)`, which equals `ceil(25.5(i+j))` except when *both* `i` and `j`
//!   are odd: then each index was rounded up by half a bit, the sum is one bit more than limb
//!   `i+j`'s offset, and the product must be doubled.
//!
//! Limbs are signed so that subtraction never needs a "+2p" bias, and after every operation we
//! *carry* the limbs back into the ranges `[-2^25, 2^25)` (even limbs) / `[-2^24, 2^24)` (odd
//! limbs), up to a tiny excess in limb 1. Every public operation returns carried limbs, so
//! inputs to the next operation are always small and no caller has to reason about bounds.
//! The value of an `Fe` is only defined mod p: two `Fe`s with different limbs may be equal.
//! [`Fe::to_bytes`] produces the unique canonical encoding.
//!
//! # Constant time
//!
//! Nothing here branches on, or indexes memory by, limb values. Loops have fixed bounds and the
//! only conditionals depend on loop indices. [`Fe::cswap`] / [`Fe::cmov`] use masks, not
//! branches.

/// Bit width of limb `i`: 26 for even limbs, 25 for odd.
const fn width(i: usize) -> u32 {
    if i & 1 == 0 { 26 } else { 25 }
}

/// Bit offset of limb `i` within the 255-bit number: `ceil(25.5·i)`.
const OFFSETS: [usize; 10] = [0, 26, 51, 77, 102, 128, 153, 179, 204, 230];

/// An element of GF(2^255 - 19) in the 32-bit representation (see the module docs).
#[derive(Clone, Copy)]
pub struct Fe(pub(crate) [i32; 10]);

impl_common!();

impl Fe {
    /// 0.
    pub const ZERO: Fe = Fe([0; 10]);
    /// 1.
    pub const ONE: Fe = Fe([1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    /// Decodes 32 little-endian bytes, **ignoring the top bit** (bit 255), as RFC 7748 §5
    /// requires for u-coordinates and RFC 8032 §5.1.3 for y-coordinates.
    ///
    /// Values in `[p, 2^255)` are accepted and silently reduced mod p. Callers that must reject
    /// non-canonical encodings (Ed25519 point decoding) check `to_bytes(from_bytes(b)) == b`.
    pub const fn from_bytes(b: &[u8; 32]) -> Fe {
        let mut h = [0i32; 10];
        let mut i = 0;
        while i < 10 {
            // Every limb fits in the 32-bit window starting at its first byte: the bit shift
            // within that byte plus the limb width is at most 32 for all ten limbs.
            let off = OFFSETS[i];
            let byte = off / 8;
            let w = u32::from_le_bytes([b[byte], b[byte + 1], b[byte + 2], b[byte + 3]]);
            // Limb 9 is masked to 25 bits, which drops bit 255.
            h[i] = ((w >> (off % 8)) & ((1u32 << width(i)) - 1)) as i32;
            i += 1;
        }
        Fe(h)
    }

    /// Encodes the canonical representative in `[0, p)` as 32 little-endian bytes (top bit 0).
    #[allow(
        clippy::wrong_self_convention,
        reason = "same signature as the exported 64-bit backend"
    )]
    pub fn to_bytes(&self) -> [u8; 32] {
        // After carrying, |value| is a little over 2^254 at most, so value ∈ (-p, p).
        let mut h = carry(self.0.map(i64::from)).0;

        // Add p (limbs 2^26 - 19, 2^25 - 1, 2^26 - 1, ...) so that value ∈ (0, 2p).
        for (i, limb) in h.iter_mut().enumerate() {
            *limb += (1 << width(i)) - 1;
        }
        h[0] -= 18;

        // q = floor((value + 19) / 2^255) is 1 if value >= p, else 0. Computed by running the
        // "+19" through the limbs with floor-division carries: nested floor divisions by
        // positive integers compose exactly, so the last carry is q.
        let mut q = (h[0] + 19) >> 26;
        for (i, limb) in h.iter().enumerate().skip(1) {
            q = (limb + q) >> width(i);
        }

        // value - q·p = (value + 19q) - q·2^255 lies in [0, p). Add 19q at the bottom, then carry
        // with floor division so every limb ends non-negative; the carry out of limb 9 is the
        // q·2^255 term, which the mask on limb 9 discards.
        h[0] += 19 * q;
        for i in 0..9 {
            let c = h[i] >> width(i);
            h[i] -= c << width(i);
            h[i + 1] += c;
        }
        h[9] &= (1 << 25) - 1;

        // Concatenate the limbs' bits (26, 25, 26, ... = 255 bits) little-endian.
        let mut out = [0u8; 32];
        let mut acc: u64 = 0;
        let mut bits = 0;
        let mut pos = 0;
        for (i, &limb) in h.iter().enumerate() {
            acc |= (limb as u64) << bits;
            bits += width(i);
            while bits >= 8 {
                out[pos] = acc as u8;
                acc >>= 8;
                bits -= 8;
                pos += 1;
            }
        }
        out[31] = acc as u8; // the last 7 bits
        out
    }

    /// `self + rhs`.
    pub fn add(&self, rhs: &Fe) -> Fe {
        let mut h = [0i64; 10];
        for (i, out) in h.iter_mut().enumerate() {
            *out = self.0[i] as i64 + rhs.0[i] as i64;
        }
        carry(h)
    }

    /// `self - rhs`. Signed limbs mean no bias is needed; carrying restores the limb ranges.
    pub fn sub(&self, rhs: &Fe) -> Fe {
        let mut h = [0i64; 10];
        for (i, out) in h.iter_mut().enumerate() {
            *out = self.0[i] as i64 - rhs.0[i] as i64;
        }
        carry(h)
    }

    /// `-self`.
    pub fn neg(&self) -> Fe {
        Fe(self.0.map(|x| -x))
    }

    /// `self · rhs`.
    ///
    /// Schoolbook multiplication: output limb `k` collects every `f[i]·g[j]` with
    /// `i + j ≡ k (mod 10)`. Terms with `i + j ≥ 10` wrapped past 2^255 and are multiplied by 19;
    /// terms with both `i` and `j` odd sit one bit higher than limb `k` and are doubled (module
    /// docs). The doubled/×19 factors are applied to the *inputs* (`2·f[i]`, `19·g[j]`), which
    /// stay below 2^31, so each term is a single signed 32×32→64 multiply.
    ///
    /// Bounds: carried inputs have |limb| ≤ ~2^26, so |2f| ≤ 2^27 and |19g| < 2^30.3; each term
    /// is below 2^57.3 and ten of them below 2^60.7, well inside an i64.
    pub fn mul(&self, rhs: &Fe) -> Fe {
        let f = &self.0;
        let g = &rhs.0;
        let g19 = g.map(|x| 19 * x);
        let mut h = [0i64; 10];
        for i in 0..10 {
            let fi = f[i];
            let fi2 = 2 * fi;
            for j in 0..10 {
                let a = if i & j & 1 == 1 { fi2 } else { fi };
                let b = if i + j >= 10 { g19[j] } else { g[j] };
                h[(i + j) % 10] += a as i64 * b as i64;
            }
        }
        carry(h)
    }

    /// `self²`. Same as `mul(self, self)` but each cross term `f[i]·f[j]` (i ≠ j) is computed
    /// once and doubled, so it needs 55 limb products instead of 100.
    ///
    /// Factors: ×2 for a cross term, ×2 if both indices are odd, ×19 if `i + j ≥ 10`. The first
    /// two go on `f[i]` (at most ×4, < 2^28.1), the ×19 on `f[j]` (< 2^30.3).
    pub fn square(&self) -> Fe {
        let f = &self.0;
        let mut h = [0i64; 10];
        for i in 0..10 {
            for j in i..10 {
                let mut a = f[i];
                if i != j {
                    a *= 2;
                }
                if i & j & 1 == 1 {
                    a *= 2;
                }
                let b = if i + j >= 10 { 19 * f[j] } else { f[j] };
                h[(i + j) % 10] += a as i64 * b as i64;
            }
        }
        carry(h)
    }

    /// `self · k` for a small constant `k` (|k| < 2^20), e.g. the X25519 constant 121665.
    pub fn mul_small(&self, k: i32) -> Fe {
        carry(self.0.map(|x| x as i64 * k as i64))
    }

    /// If `choice == 1`, swaps `a` and `b`; if `choice == 0`, leaves them. `choice` must be 0 or
    /// 1. Branch-free: `mask` is all-ones or all-zeros and `a ^ b` is applied under it.
    pub fn cswap(a: &mut Fe, b: &mut Fe, choice: u32) {
        let mask = core::hint::black_box(0u32.wrapping_sub(choice)) as i32;
        for i in 0..10 {
            let t = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    }

    /// If `choice == 1`, sets `self = src`; if 0, leaves `self`. `choice` must be 0 or 1.
    pub fn cmov(&mut self, src: &Fe, choice: u32) {
        let mask = core::hint::black_box(0u32.wrapping_sub(choice)) as i32;
        for i in 0..10 {
            self.0[i] ^= mask & (self.0[i] ^ src.0[i]);
        }
    }
}

/// Carries 64-bit limb accumulators back into the 26/25-bit signed ranges.
///
/// Each step moves `c = round(h[i] / 2^w)` from limb `i` to limb `i+1` (so `h[i]` ends in
/// `[-2^(w-1), 2^(w-1))`). The carry out of limb 9 has weight 2^255 ≡ 19 and goes to limb 0 times
/// 19; one more carry from limb 0 to limb 1 finishes the job.
///
/// Bounds: with |h[i]| < 2^61 the carries are below 2^36 (2^38 into limb 0 after ×19), so the
/// final carry 0→1 is below 2^13 and limb 1 ends within `±(2^24 + 2^13)`. Everything fits i32.
fn carry(mut h: [i64; 10]) -> Fe {
    for i in 0..9 {
        let w = width(i);
        let c = (h[i] + (1 << (w - 1))) >> w;
        h[i] -= c << w;
        h[i + 1] += c;
    }
    let c = (h[9] + (1 << 24)) >> 25;
    h[9] -= c << 25;
    h[0] += 19 * c;
    let c = (h[0] + (1 << 25)) >> 26;
    h[0] -= c << 26;
    h[1] += c;
    Fe(h.map(|x| x as i32))
}
