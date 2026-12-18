//! Portable 32-bit Poly1305 backend: five 26-bit limbs, 32×32→64 products.
//!
//! Numbers mod p are kept as `h = h0 + h1·2^26 + h2·2^52 + h3·2^78 + h4·2^104`, each limb in a
//! `u32` (5 × 26 = 130 bits). This is chosen for 32-bit MCUs, in particular the Cortex-M0+, which
//! only has a 32×32→32 multiply: every product is a `u32 × u32 → u64` (a short, fixed sequence of
//! instructions there), and all sums fit in `u64` with room to spare, so no carries are lost.
//!
//! Multiplying limb `i` of `h` by limb `j` of `r` gives a term at weight `2^(26(i+j))`. When
//! `i + j ≥ 5` that weight is `2^130 · 2^(26(i+j-5))`, and since `2^130 ≡ 5 (mod p)` the term
//! can be folded down to position `i + j - 5` after multiplying by 5. So we precompute
//! `s_j = 5·r_j` and each output limb is a sum of exactly five products:
//!
//! ```text
//!   d0 = h0·r0 + h1·s4 + h2·s3 + h3·s2 + h4·s1
//!   d1 = h0·r1 + h1·r0 + h2·s4 + h3·s3 + h4·s2
//!   d2 = h0·r2 + h1·r1 + h2·r0 + h3·s4 + h4·s3
//!   d3 = h0·r3 + h1·r2 + h2·r1 + h3·r0 + h4·s4
//!   d4 = h0·r4 + h1·r3 + h2·r2 + h3·r1 + h4·r0
//! ```
//!
//! Bounds: after a block is added, every `h` limb is below `2^27.1`; clamping keeps every `r`
//! limb below `2^26`, so `s_j < 2^28.4`. Each product is then below `2^55.5` and five of them below
//! `2^58`, which fits `u64`. A carry pass then brings the limbs back to 26 bits (the carry out of
//! `d4` re-enters at `h0` multiplied by 5, for the same reason as above). `h` is only "partially
//! reduced" between blocks: it may be slightly above `p`, which is fine because the next
//! multiplication does not care. The full reduction to `[0, p)` happens once, in
//! [`Core::finalize`].

use super::le32;

/// Low 26 bits.
const MASK26: u32 = 0x03ff_ffff;

/// `a × b` as a full 64-bit product.
#[inline(always)]
fn mul(a: u32, b: u32) -> u64 {
    u64::from(a) * u64::from(b)
}

/// Key and accumulator in 26-bit limbs. Wiped on drop.
pub(crate) struct Core {
    /// Clamped `r` as 26-bit limbs.
    r: [u32; 5],
    /// `5 · r[1..5]`, see the module docs (index 0 unused, kept for readable indexing).
    s5: [u32; 5],
    /// `s` (the part added at the end) as four little-endian words.
    pad: [u32; 4],
    /// Accumulator, 26-bit limbs, partially reduced.
    h: [u32; 5],
}

impl Drop for Core {
    fn drop(&mut self) {
        self.r = [0; 5];
        self.s5 = [0; 5];
        self.pad = [0; 4];
        self.h = [0; 5];
        core::hint::black_box(&mut *self);
    }
}

impl Core {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        // Clamp r (RFC 8439 §2.5): clear the top 4 bits of bytes 3, 7, 11, 15 and the bottom 2
        // bits of bytes 4, 8, 12. As little-endian words that is these four masks.
        let t0 = le32(&key[0..4]) & 0x0fff_ffff;
        let t1 = le32(&key[4..8]) & 0x0fff_fffc;
        let t2 = le32(&key[8..12]) & 0x0fff_fffc;
        let t3 = le32(&key[12..16]) & 0x0fff_fffc;

        // Re-slice the 128-bit r into 26-bit limbs (bit offsets 0, 26, 52, 78, 104).
        let r = [
            t0 & MASK26,
            ((t0 >> 26) | (t1 << 6)) & MASK26,
            ((t1 >> 20) | (t2 << 12)) & MASK26,
            ((t2 >> 14) | (t3 << 18)) & MASK26,
            t3 >> 8,
        ];
        // Clamping guarantees r[i] < 2^26, so 5·r[i] < 2^29 cannot overflow.
        let s5 = [0, r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];

        let pad = [
            le32(&key[16..20]),
            le32(&key[20..24]),
            le32(&key[24..28]),
            le32(&key[28..32]),
        ];
        Core {
            r,
            s5,
            pad,
            h: [0; 5],
        }
    }

    /// Absorbs full 16-byte blocks (each with the implicit 2^128 bit).
    pub(crate) fn blocks(&mut self, blocks: &[[u8; 16]]) {
        for b in blocks {
            self.block(b, 1 << 24);
        }
    }

    /// Absorbs the already padded final partial block (no implicit 2^128 bit).
    pub(crate) fn last_block(&mut self, b: &[u8; 16]) {
        self.block(b, 0);
    }

    /// Absorbs one 16-byte block. `hibit` is the appended `1` bit as seen from limb 4: `1 << 24`
    /// (= 2^128) for a full block, `0` for the already-padded final partial block.
    #[inline(always)]
    fn block(&mut self, m: &[u8; 16], hibit: u32) {
        let [r0, r1, r2, r3, r4] = self.r;
        let [_, s1, s2, s3, s4] = self.s5;
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;

        // h += m, with m split into 26-bit limbs like r above.
        let t0 = le32(&m[0..4]);
        let t1 = le32(&m[4..8]);
        let t2 = le32(&m[8..12]);
        let t3 = le32(&m[12..16]);
        h0 += t0 & MASK26;
        h1 += ((t0 >> 26) | (t1 << 6)) & MASK26;
        h2 += ((t1 >> 20) | (t2 << 12)) & MASK26;
        h3 += ((t2 >> 14) | (t3 << 18)) & MASK26;
        h4 += (t3 >> 8) | hibit;

        // h *= r (mod p), see the module docs for the derivation.
        let d0 = mul(h0, r0) + mul(h1, s4) + mul(h2, s3) + mul(h3, s2) + mul(h4, s1);
        let mut d1 = mul(h0, r1) + mul(h1, r0) + mul(h2, s4) + mul(h3, s3) + mul(h4, s2);
        let mut d2 = mul(h0, r2) + mul(h1, r1) + mul(h2, r0) + mul(h3, s4) + mul(h4, s3);
        let mut d3 = mul(h0, r3) + mul(h1, r2) + mul(h2, r1) + mul(h3, r0) + mul(h4, s4);
        let mut d4 = mul(h0, r4) + mul(h1, r3) + mul(h2, r2) + mul(h3, r1) + mul(h4, r0);

        // Carry pass back to 26-bit limbs. The carry out of the top limb is worth 2^130 ≡ 5.
        d1 += d0 >> 26;
        h0 = (d0 as u32) & MASK26;
        d2 += d1 >> 26;
        h1 = (d1 as u32) & MASK26;
        d3 += d2 >> 26;
        h2 = (d2 as u32) & MASK26;
        d4 += d3 >> 26;
        h3 = (d3 as u32) & MASK26;
        let top = d4 >> 26; // < 2^32
        h4 = (d4 as u32) & MASK26;
        // Done in u64: top·5 can exceed u32.
        let t = u64::from(h0) + top * 5;
        h0 = (t as u32) & MASK26;
        h1 += (t >> 26) as u32; // h1 may now be slightly above 2^26; the next block absorbs that.

        self.h = [h0, h1, h2, h3, h4];
    }

    /// Fully reduces the accumulator and returns `(h mod p) + s mod 2^128`.
    pub(crate) fn finalize(&self) -> [u8; 16] {
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;

        // 1. Full carry pass with wrap-around: afterwards h0, h2, h3, h4 < 2^26 and h1 is at most a
        //    few units above 2^26.
        h2 += h1 >> 26;
        h1 &= MASK26;
        h3 += h2 >> 26;
        h2 &= MASK26;
        h4 += h3 >> 26;
        h3 &= MASK26;
        h0 += (h4 >> 26) * 5;
        h4 &= MASK26;
        h1 += h0 >> 26;
        h0 &= MASK26;
        // 2. Carry once more without wrap-around so h0..h3 are all < 2^26. h4 can end up at 2^26
        //    only if h ≥ 2^130 > p, in which case step 3 always picks g.
        h2 += h1 >> 26;
        h1 &= MASK26;
        h3 += h2 >> 26;
        h2 &= MASK26;
        h4 += h3 >> 26;
        h3 &= MASK26;

        // 3. Now h < 2p. Compute g = h + 5 - 2^130 = h - p. If that does not go negative, h ≥ p
        //    and the answer is g, otherwise h. Selected with a mask, not a branch.
        let mut g0 = h0 + 5;
        let mut g1 = h1 + (g0 >> 26);
        g0 &= MASK26;
        let mut g2 = h2 + (g1 >> 26);
        g1 &= MASK26;
        let mut g3 = h3 + (g2 >> 26);
        g2 &= MASK26;
        let g4 = (h4 + (g3 >> 26)).wrapping_sub(1 << 26);
        g3 &= MASK26;
        // Top bit of g4 set ⇔ h < p. use_g = all ones if h ≥ p, else zero.
        let use_g = (g4 >> 31).wrapping_sub(1);
        let keep_h = !use_g;
        h0 = (h0 & keep_h) | (g0 & use_g);
        h1 = (h1 & keep_h) | (g1 & use_g);
        h2 = (h2 & keep_h) | (g2 & use_g);
        h3 = (h3 & keep_h) | (g3 & use_g);
        h4 = (h4 & keep_h) | (g4 & use_g);

        // 4. Repack the 26-bit limbs as four 32-bit words (h mod 2^128; bits 128 and 129 drop
        //    out, as the RFC's "mod 2^128" asks) and add s with carry propagation.
        let w0 = h0 | (h1 << 26);
        let w1 = (h1 >> 6) | (h2 << 20);
        let w2 = (h2 >> 12) | (h3 << 14);
        let w3 = (h3 >> 18) | (h4 << 8);

        let mut tag = [0u8; 16];
        let mut carry = 0u64;
        for (i, (w, p)) in [w0, w1, w2, w3].into_iter().zip(self.pad).enumerate() {
            let t = u64::from(w) + u64::from(p) + carry;
            tag[4 * i..4 * i + 4].copy_from_slice(&(t as u32).to_le_bytes());
            carry = t >> 32;
        }
        tag
    }
}
