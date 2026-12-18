//! AArch64 (little-endian) AES-256-GCM using ARMv8 Crypto Extensions (AES + PMULL).
//!
//! Only called after confirming `aes` (which implies `pmull` on ARMv8) and `neon` are supported
//! (see `hw/mod.rs`).

use core::arch::aarch64::*;
use core::fmt;

use crate::aead::AeadError;
use crate::util::{ct_eq, zeroize};

use super::super::{KEY_LEN, NONCE_LEN, TAG_LEN};

/// Round constants `Rcon[1..=7]` for AES-256 key expansion.
const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

/// High 64-bit half of the reflected GCM polynomial `P*(t) = t^128 + POLY_HI * t^64 + 1`.
const POLY_HI: u64 = 0xC200_0000_0000_0000;

/// Pre-expanded ARMv8 AES + PMULL key state.
pub(crate) struct ArmAesKey {
    rk: [uint8x16_t; 15],
    /// Precomputed GHASH powers `H_bar^1 .. H_bar^8` in reflected Montgomery domain.
    h_pow: [uint64x2_t; 8],
    /// `h_pow[k].lo ^ h_pow[k].hi` for Karatsuba GHASH.
    h_xor: [u64; 8],
}

impl fmt::Debug for ArmAesKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArmAesKey").finish_non_exhaustive()
    }
}

impl Drop for ArmAesKey {
    fn drop(&mut self) {
        // SAFETY: `self.rk` and `self.h_pow` are plain POD SIMD arrays owned mutably by `self`.
        unsafe {
            core::ptr::write_bytes(self.rk.as_mut_ptr(), 0, self.rk.len());
            core::ptr::write_bytes(self.h_pow.as_mut_ptr(), 0, self.h_pow.len());
        }
        for w in self.h_xor.iter_mut() {
            *w = 0;
        }
        core::hint::black_box(&mut self.rk);
        core::hint::black_box(&mut self.h_pow);
        core::hint::black_box(&mut self.h_xor);
    }
}

#[inline]
#[target_feature(enable = "neon")]
fn load16(src: &[u8; 16]) -> uint8x16_t {
    // SAFETY: `src` is a valid 16-byte array; `vld1q_u8` has no alignment requirement.
    unsafe { vld1q_u8(src.as_ptr()) }
}

#[inline]
#[target_feature(enable = "neon")]
fn store16(dst: &mut [u8; 16], v: uint8x16_t) {
    // SAFETY: `dst` is a valid mutable 16-byte array; `vst1q_u8` has no alignment requirement.
    unsafe { vst1q_u8(dst.as_mut_ptr(), v) }
}

/// Reverses all 16 bytes of a vector (GCM big-endian <-> reflected polynomial domain).
#[inline]
#[target_feature(enable = "neon")]
fn bswap128(x: uint8x16_t) -> uint64x2_t {
    let r = vrev64q_u8(x);
    vreinterpretq_u64_u8(vextq_u8::<8>(r, r))
}

#[inline]
#[target_feature(enable = "neon")]
fn bswap128_u8(x: uint64x2_t) -> uint8x16_t {
    let r = vrev64q_u8(vreinterpretq_u8_u64(x));
    vextq_u8::<8>(r, r)
}

/// Evaluates the AES S-box on 4 bytes in `w` via `AESE` on 4 identical columns (ShiftRows is a no-op).
#[inline]
#[target_feature(enable = "aes,neon")]
fn sub_word_arm(w: u32) -> u32 {
    let v = vreinterpretq_u8_u32(vdupq_n_u32(w));
    let s = vaeseq_u8(v, vdupq_n_u8(0));
    vgetq_lane_u32::<0>(vreinterpretq_u32_u8(s))
}

/// Expands a 256-bit key into 15 ARMv8 AES round keys.
#[target_feature(enable = "aes,neon")]
fn expand_key_arm(key: &[u8; KEY_LEN]) -> [uint8x16_t; 15] {
    let mut w = [0u32; 60];
    for (word, chunk) in w[..8].iter_mut().zip(key.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*chunk);
    }
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp = sub_word_arm(temp.rotate_right(8)) ^ u32::from(RCON[i / 8 - 1]);
        } else if i % 8 == 4 {
            temp = sub_word_arm(temp);
        }
        w[i] = w[i - 8] ^ temp;
    }

    let mut rk = [vdupq_n_u8(0); 15];
    for (r, slot) in rk.iter_mut().enumerate() {
        let mut blk = [0u8; 16];
        for c in 0..4 {
            blk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c].to_le_bytes());
        }
        *slot = load16(&blk);
        zeroize(&mut blk);
    }
    for word in w.iter_mut() {
        *word = 0;
    }
    core::hint::black_box(&mut w);
    rk
}

/// Encrypts one block with ARMv8 AES-256 (`AESE` = ARK->SR->SB, `AESMC` = MC).
#[inline]
#[target_feature(enable = "aes,neon")]
fn aes_encrypt_block(rk: &[uint8x16_t; 15], mut s: uint8x16_t) -> uint8x16_t {
    for &k in &rk[..13] {
        s = vaesmcq_u8(vaeseq_u8(s, k));
    }
    veorq_u8(vaeseq_u8(s, rk[13]), rk[14])
}

/// Computes `h * t mod P*(t)` in the reflected domain (constant-time).
#[inline]
#[target_feature(enable = "neon")]
fn gf_mul_by_t(h: uint64x2_t) -> uint64x2_t {
    let carry_mid = vextq_u64::<1>(vdupq_n_u64(0), vshrq_n_u64::<63>(h));
    let shifted = vorrq_u64(vshlq_n_u64::<1>(h), carry_mid);
    let mask = vdupq_laneq_s32::<3>(vshrq_n_s32::<31>(vreinterpretq_s32_u64(h)));
    let poly = vcombine_u64(vcreate_u64(1), vcreate_u64(POLY_HI));
    veorq_u64(shifted, vandq_u64(vreinterpretq_u64_s32(mask), poly))
}

/// 2-`PMULL` Montgomery reduction of `(lo, hi)` by `t^{-128} mod P*(t)`.
#[inline]
#[target_feature(enable = "aes,neon")]
fn mont_reduce(lo: uint64x2_t, hi: uint64x2_t) -> uint64x2_t {
    let a = vreinterpretq_u64_p128(vmull_p64(vgetq_lane_u64::<0>(lo), POLY_HI));
    let lo2 = veorq_u64(vextq_u64::<1>(lo, lo), a);
    let b = vreinterpretq_u64_p128(vmull_p64(vgetq_lane_u64::<0>(lo2), POLY_HI));
    veorq_u64(veorq_u64(hi, vextq_u64::<1>(lo2, lo2)), b)
}

#[inline]
#[target_feature(enable = "aes,neon")]
fn karatsuba_acc(
    lo: &mut uint64x2_t,
    mid: &mut uint64x2_t,
    hi: &mut uint64x2_t,
    x: uint64x2_t,
    h: uint64x2_t,
    h_xor: u64,
) {
    let x0 = vgetq_lane_u64::<0>(x);
    let x1 = vgetq_lane_u64::<1>(x);
    let h0 = vgetq_lane_u64::<0>(h);
    *lo = veorq_u64(*lo, vreinterpretq_u64_p128(vmull_p64(x0, h0)));
    *hi = veorq_u64(
        *hi,
        vreinterpretq_u64_p128(vmull_high_p64(
            vreinterpretq_p64_u64(x),
            vreinterpretq_p64_u64(h),
        )),
    );
    *mid = veorq_u64(*mid, vreinterpretq_u64_p128(vmull_p64(x0 ^ x1, h_xor)));
}

#[inline]
#[target_feature(enable = "aes,neon")]
fn karatsuba_reduce(lo: uint64x2_t, mid: uint64x2_t, hi: uint64x2_t) -> uint64x2_t {
    let mid = veorq_u64(mid, veorq_u64(lo, hi));
    let zero = vdupq_n_u64(0);
    let lo = veorq_u64(lo, vextq_u64::<1>(zero, mid));
    let hi = veorq_u64(hi, vextq_u64::<1>(mid, zero));
    mont_reduce(lo, hi)
}

#[inline]
#[target_feature(enable = "aes,neon")]
fn ghash_mul_single(a: uint64x2_t, b: uint64x2_t, b_xor: u64) -> uint64x2_t {
    let a0 = vgetq_lane_u64::<0>(a);
    let a1 = vgetq_lane_u64::<1>(a);
    let b0 = vgetq_lane_u64::<0>(b);
    let lo = vreinterpretq_u64_p128(vmull_p64(a0, b0));
    let hi = vreinterpretq_u64_p128(vmull_high_p64(
        vreinterpretq_p64_u64(a),
        vreinterpretq_p64_u64(b),
    ));
    let mid = vreinterpretq_u64_p128(vmull_p64(a0 ^ a1, b_xor));
    karatsuba_reduce(lo, mid, hi)
}

#[inline]
#[target_feature(enable = "aes,neon")]
fn ghash_absorb_n(
    y: uint64x2_t,
    blocks: &[uint64x2_t],
    h_pow: &[uint64x2_t; 8],
    h_xor: &[u64; 8],
) -> uint64x2_t {
    let n = blocks.len();
    debug_assert!((1..=8).contains(&n));
    let zero = vdupq_n_u64(0);
    let mut lo = zero;
    let mut mid = zero;
    let mut hi = zero;
    karatsuba_acc(
        &mut lo,
        &mut mid,
        &mut hi,
        veorq_u64(blocks[0], y),
        h_pow[n - 1],
        h_xor[n - 1],
    );
    for i in 1..n {
        karatsuba_acc(
            &mut lo,
            &mut mid,
            &mut hi,
            blocks[i],
            h_pow[n - 1 - i],
            h_xor[n - 1 - i],
        );
    }
    karatsuba_reduce(lo, mid, hi)
}

#[target_feature(enable = "aes,neon")]
fn ghash_absorb_slice(
    mut y: uint64x2_t,
    data: &[u8],
    h_pow: &[uint64x2_t; 8],
    h_xor: &[u64; 8],
) -> uint64x2_t {
    let zero = vdupq_n_u64(0);
    let (chunks128, rem) = data.as_chunks::<128>();
    for chunk in chunks128 {
        let raw = chunk.as_chunks::<16>().0;
        let mut lo = zero;
        let mut mid = zero;
        let mut hi = zero;
        let b0 = veorq_u64(bswap128(load16(&raw[0])), y);
        karatsuba_acc(&mut lo, &mut mid, &mut hi, b0, h_pow[7], h_xor[7]);
        for i in 1..8 {
            let bi = bswap128(load16(&raw[i]));
            karatsuba_acc(&mut lo, &mut mid, &mut hi, bi, h_pow[7 - i], h_xor[7 - i]);
        }
        y = karatsuba_reduce(lo, mid, hi);
    }

    let (full, tail) = rem.as_chunks::<16>();
    let mut buf = [zero; 8];
    let mut n = 0;
    for b in full {
        buf[n] = bswap128(load16(b));
        n += 1;
    }
    if !tail.is_empty() {
        let mut last = [0u8; 16];
        last[..tail.len()].copy_from_slice(tail);
        buf[n] = bswap128(load16(&last));
        n += 1;
    }
    if n > 0 {
        y = ghash_absorb_n(y, &buf[..n], h_pow, h_xor);
    }
    y
}

#[inline]
#[target_feature(enable = "aes,neon")]
fn finalize_tag(
    y: uint64x2_t,
    aad_len: usize,
    ct_len: usize,
    h1: uint64x2_t,
    h1_xor: u64,
    e_j0: uint8x16_t,
) -> [u8; TAG_LEN] {
    let len_blk = vcombine_u64(
        vcreate_u64(ct_len as u64 * 8),
        vcreate_u64(aad_len as u64 * 8),
    );
    let y = ghash_mul_single(veorq_u64(y, len_blk), h1, h1_xor);
    let tag_vec = veorq_u8(bswap128_u8(y), e_j0);
    let mut tag = [0u8; TAG_LEN];
    store16(&mut tag, tag_vec);
    tag
}

/// Runs 8-block pipelined ARMv8 AES-256-CTR over `buf` starting at counter `2`.
#[target_feature(enable = "aes,neon")]
fn ctr_xor_arm(rk: &[uint8x16_t; 15], nonce: &[u8; NONCE_LEN], buf: &mut [u8]) {
    let mut base_bytes = [0u8; 16];
    base_bytes[..NONCE_LEN].copy_from_slice(nonce);
    let base = vreinterpretq_u32_u8(load16(&base_bytes));
    let mut ctr: u32 = 2;

    let (chunks128, rem) = buf.as_chunks_mut::<128>();
    for chunk in chunks128 {
        let mut s = [vdupq_n_u8(0); 8];
        for slot in &mut s {
            *slot = vreinterpretq_u8_u32(vsetq_lane_u32::<3>(ctr.to_be(), base));
            ctr = ctr.wrapping_add(1);
        }
        for &k in &rk[..13] {
            for slot in &mut s {
                *slot = vaesmcq_u8(vaeseq_u8(*slot, k));
            }
        }
        let k13 = rk[13];
        let k14 = rk[14];
        for (dst, &sv) in chunk.as_chunks_mut::<16>().0.iter_mut().zip(s.iter()) {
            let ks = veorq_u8(vaeseq_u8(sv, k13), k14);
            store16(dst, veorq_u8(load16(dst), ks));
        }
    }

    let (full, tail) = rem.as_chunks_mut::<16>();
    for dst in full {
        let blk = vreinterpretq_u8_u32(vsetq_lane_u32::<3>(ctr.to_be(), base));
        ctr = ctr.wrapping_add(1);
        let ks = aes_encrypt_block(rk, blk);
        store16(dst, veorq_u8(load16(dst), ks));
    }
    if !tail.is_empty() {
        let blk = vreinterpretq_u8_u32(vsetq_lane_u32::<3>(ctr.to_be(), base));
        let ks = aes_encrypt_block(rk, blk);
        let mut ks_bytes = [0u8; 16];
        store16(&mut ks_bytes, ks);
        for (d, s) in tail.iter_mut().zip(ks_bytes.iter()) {
            *d ^= *s;
        }
        zeroize(&mut ks_bytes);
    }
}

impl ArmAesKey {
    #[target_feature(enable = "aes,neon")]
    pub(crate) fn new(key: &[u8; KEY_LEN]) -> Self {
        let rk = expand_key_arm(key);
        let h_raw = aes_encrypt_block(&rk, vdupq_n_u8(0));
        let h1 = gf_mul_by_t(bswap128(h_raw));
        let h1_xor = vgetq_lane_u64::<0>(h1) ^ vgetq_lane_u64::<1>(h1);

        let mut h_pow = [vdupq_n_u64(0); 8];
        let mut h_xor = [0u64; 8];
        h_pow[0] = h1;
        h_xor[0] = h1_xor;
        for i in 1..8 {
            let hi = ghash_mul_single(h_pow[i - 1], h1, h1_xor);
            h_pow[i] = hi;
            h_xor[i] = vgetq_lane_u64::<0>(hi) ^ vgetq_lane_u64::<1>(hi);
        }
        Self { rk, h_pow, h_xor }
    }

    #[target_feature(enable = "aes,neon")]
    pub(crate) fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        let mut j0 = [0u8; 16];
        j0[..NONCE_LEN].copy_from_slice(nonce);
        j0[15] = 1;
        let e_j0 = aes_encrypt_block(&self.rk, load16(&j0));

        ctr_xor_arm(&self.rk, nonce, buf);
        let y = ghash_absorb_slice(vdupq_n_u64(0), aad, &self.h_pow, &self.h_xor);
        let y = ghash_absorb_slice(y, buf, &self.h_pow, &self.h_xor);
        finalize_tag(y, aad.len(), buf.len(), self.h_pow[0], self.h_xor[0], e_j0)
    }

    #[target_feature(enable = "aes,neon")]
    pub(crate) fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadError> {
        let mut j0 = [0u8; 16];
        j0[..NONCE_LEN].copy_from_slice(nonce);
        j0[15] = 1;
        let e_j0 = aes_encrypt_block(&self.rk, load16(&j0));

        let y = ghash_absorb_slice(vdupq_n_u64(0), aad, &self.h_pow, &self.h_xor);
        let y = ghash_absorb_slice(y, buf, &self.h_pow, &self.h_xor);
        let mut expected =
            finalize_tag(y, aad.len(), buf.len(), self.h_pow[0], self.h_xor[0], e_j0);
        let ok = ct_eq(&expected, tag);
        zeroize(&mut expected);
        if !ok {
            zeroize(buf);
            return Err(AeadError);
        }
        ctr_xor_arm(&self.rk, nonce, buf);
        Ok(())
    }
}
