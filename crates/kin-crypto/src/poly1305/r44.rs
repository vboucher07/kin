//! 64-bit Poly1305 backend: three limbs of 44, 44 and 42 bits, 64×64→128 products.
//!
//! Selected automatically on `target_pointer_width = "64"`. Numbers mod p are kept as
//! `h = h0 + h1·2^44 + h2·2^88` (44 + 44 + 42 = 130 bits) in `u64`s. A multiplication by `r` is
//! then nine 64×64→128 products instead of twenty-five 32×32→64 ones.
//!
//! # Folding
//!
//! A term `h_i·r_j` with `i + j ≥ 3` has weight at least `2^132 = 4·2^130 ≡ 20 (mod p)`, so it is
//! folded down two limbs (`2^132` → `2^0`, `2^176` → `2^44`) after multiplying by 20. With
//! `s_j = 20·r_j`:
//!
//! ```text
//!   d0 = h0·r0 + h1·s2 + h2·s1
//!   d1 = h0·r1 + h1·r0 + h2·s2
//!   d2 = h0·r2 + h1·r1 + h2·r0
//! ```
//!
//! The carry out of `d2` (above bit 42 of limb 2, i.e. at `2^130`) re-enters limb 0 times 5.
//!
//! # Four blocks at a time
//!
//! For runs of four full blocks `m0..m3` we use
//!
//! ```text
//!   h ← (h + m0)·r⁴ + m1·r³ + m2·r² + m3·r
//! ```
//!
//! which equals four sequential steps but has four independent multiplications instead of a
//! chain of four, so the CPU can overlap them, and needs one carry pass instead of four.
//! `r²`, `r³`, `r⁴` are precomputed (carried, so their limbs obey the same bounds as `r`).
//!
//! # Bounds
//!
//! Clamped `r` has limbs below `2^44, 2^44, 2^42`; the precomputed powers come out of the carry
//! pass with limb 1 at most `2^44 + 2^12`. So `s_1 < 2^48.4`, `s_2 < 2^46.4`. The accumulator
//! after a carry pass has limbs below `2^44, 2^44 + 2^12, 2^42`; adding a message block (limbs
//! below `2^44, 2^44, 2^41`) keeps them below `2^45, 2^45.01, 2^43`. Every product is then below
//! `2^93.5` and a column of three below `2^95`; four such columns summed below `2^97`, far
//! inside `u128`. The carries out are below `2^53` and `2^55` (×5 < `2^58`), so the `u64` limb
//! arithmetic after the carry pass cannot overflow either.
//!
//! # Constant time
//!
//! Straight-line code; the only branches depend on the number of blocks. The final reduction
//! uses a mask select.

const M44: u64 = (1 << 44) - 1;
const M42: u64 = (1 << 42) - 1;

#[inline(always)]
fn m(a: u64, b: u64) -> u128 {
    u128::from(a) * u128::from(b)
}

#[inline(always)]
fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// A power of `r` with its ×20 multiples.
#[derive(Clone, Copy)]
struct Pow {
    r: [u64; 3],
    /// `[20·r1, 20·r2]`.
    s: [u64; 2],
}

impl Pow {
    fn new(r: [u64; 3]) -> Self {
        Pow {
            r,
            s: [r[1] * 20, r[2] * 20],
        }
    }
}

/// Column sums of `a · p` (not yet carried).
#[inline(always)]
fn mul_cols(a: [u64; 3], p: &Pow) -> [u128; 3] {
    let [a0, a1, a2] = a;
    let [r0, r1, r2] = p.r;
    let [s1, s2] = p.s;
    [
        m(a0, r0) + m(a1, s2) + m(a2, s1),
        m(a0, r1) + m(a1, r0) + m(a2, s2),
        m(a0, r2) + m(a1, r1) + m(a2, r0),
    ]
}

/// Carries column sums back to 44/44/42-bit limbs (limb 1 may end up to 2^12 over).
#[inline(always)]
fn carry(d: [u128; 3]) -> [u64; 3] {
    let d1 = d[1] + (d[0] >> 44);
    let mut h0 = d[0] as u64 & M44;
    let d2 = d[2] + (d1 >> 44);
    let mut h1 = d1 as u64 & M44;
    let h2 = d2 as u64 & M42;
    h0 += ((d2 >> 42) as u64) * 5;
    h1 += h0 >> 44;
    h0 &= M44;
    [h0, h1, h2]
}

/// A 16-byte block as limbs, with `hibit` (`1 << 40` = 2^128 for a full block, else 0).
#[inline(always)]
fn load(b: &[u8; 16], hibit: u64) -> [u64; 3] {
    let t0 = le64(&b[0..8]);
    let t1 = le64(&b[8..16]);
    [
        t0 & M44,
        ((t0 >> 44) | (t1 << 20)) & M44,
        ((t1 >> 24) & M42) | hibit,
    ]
}

#[inline(always)]
fn add(a: [u64; 3], b: [u64; 3]) -> [u64; 3] {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}

/// Key, powers of `r` and accumulator. Wiped on drop.
pub(crate) struct Core {
    /// `r, r², r³, r⁴`.
    pows: [Pow; 4],
    /// `s` (the part added at the end) as two little-endian words.
    pad: [u64; 2],
    h: [u64; 3],
}

impl Drop for Core {
    fn drop(&mut self) {
        self.pows = [Pow {
            r: [0; 3],
            s: [0; 2],
        }; 4];
        self.pad = [0; 2];
        self.h = [0; 3];
        core::hint::black_box(&mut *self);
    }
}

impl Core {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        // Clamp r (RFC 8439 §2.5) and split it at bits 44 and 88: these are the clamp mask
        // 0x0ffffffc0ffffffc0ffffffc0fffffff cut into the same limbs.
        let t0 = le64(&key[0..8]);
        let t1 = le64(&key[8..16]);
        let r = [
            t0 & 0x0ffc_0fff_ffff,
            ((t0 >> 44) | (t1 << 20)) & 0x0fff_ffc0_ffff,
            (t1 >> 24) & 0x000f_ffff_fc0f,
        ];
        let r1 = Pow::new(r);
        let r2 = Pow::new(carry(mul_cols(r, &r1)));
        let r3 = Pow::new(carry(mul_cols(r2.r, &r1)));
        let r4 = Pow::new(carry(mul_cols(r2.r, &r2)));
        Core {
            pows: [r1, r2, r3, r4],
            pad: [le64(&key[16..24]), le64(&key[24..32])],
            h: [0; 3],
        }
    }

    /// Absorbs full 16-byte blocks (each with the implicit 2^128 bit).
    pub(crate) fn blocks(&mut self, blocks: &[[u8; 16]]) {
        const HI: u64 = 1 << 40;
        let [p1, p2, p3, p4] = &self.pows;
        let mut h = self.h;
        let (quads, rest) = blocks.as_chunks::<4>();
        for [b0, b1, b2, b3] in quads {
            let a = mul_cols(add(h, load(b0, HI)), p4);
            let b = mul_cols(load(b1, HI), p3);
            let c = mul_cols(load(b2, HI), p2);
            let d = mul_cols(load(b3, HI), p1);
            h = carry([
                a[0] + b[0] + c[0] + d[0],
                a[1] + b[1] + c[1] + d[1],
                a[2] + b[2] + c[2] + d[2],
            ]);
        }
        for b in rest {
            h = carry(mul_cols(add(h, load(b, HI)), p1));
        }
        self.h = h;
    }

    /// Absorbs the already padded final partial block (no implicit 2^128 bit).
    pub(crate) fn last_block(&mut self, b: &[u8; 16]) {
        self.h = carry(mul_cols(add(self.h, load(b, 0)), &self.pows[0]));
    }

    /// Fully reduces the accumulator and returns `(h mod p) + s mod 2^128`.
    pub(crate) fn finalize(&self) -> [u8; 16] {
        let [mut h0, mut h1, mut h2] = self.h;

        // 1. Two full carry passes with wrap-around: afterwards h0, h2 are in range and h1 is
        //    below 2^44 + 1, then one more carry 1→2 makes every limb fit; h < 2^130 + small.
        for _ in 0..2 {
            h2 += h1 >> 44;
            h1 &= M44;
            h0 += (h2 >> 42) * 5;
            h2 &= M42;
            h1 += h0 >> 44;
            h0 &= M44;
        }
        h2 += h1 >> 44;
        h1 &= M44;

        // 2. g = h + 5 - 2^130 = h - p. If it does not go negative, h ≥ p and the answer is g.
        let mut g0 = h0 + 5;
        let mut g1 = h1 + (g0 >> 44);
        g0 &= M44;
        let g2 = (h2 + (g1 >> 44)).wrapping_sub(1 << 42);
        g1 &= M44;
        // Top bit of g2 set ⇔ h < p. use_g = all ones if h ≥ p, else zero.
        let use_g = (g2 >> 63).wrapping_sub(1);
        let keep_h = !use_g;
        h0 = (h0 & keep_h) | (g0 & use_g);
        h1 = (h1 & keep_h) | (g1 & use_g);
        h2 = (h2 & keep_h) | (g2 & use_g);

        // 3. h + s mod 2^128, carrying through the limbs; bits ≥ 128 are dropped.
        let [s0, s1] = self.pad;
        h0 += s0 & M44;
        h1 += (((s0 >> 44) | (s1 << 20)) & M44) + (h0 >> 44);
        h0 &= M44;
        h2 += (s1 >> 24) + (h1 >> 44);
        h1 &= M44;

        let mut tag = [0u8; 16];
        tag[0..8].copy_from_slice(&(h0 | (h1 << 44)).to_le_bytes());
        tag[8..16].copy_from_slice(&((h1 >> 20) | (h2 << 24)).to_le_bytes());
        tag
    }
}
