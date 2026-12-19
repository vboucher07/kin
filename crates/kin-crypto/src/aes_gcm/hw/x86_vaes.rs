//! x86_64 AES-256-GCM using AVX2 + VAES + VPCLMULQDQ (256-bit YMM lanes, 2 blocks per register).
//!
//! Only called after confirming `avx2`, `vaes`, `vpclmulqdq`, `aes`, `pclmulqdq` and `ssse3` are
//! supported (see `hw/mod.rs`).
//!
//! # Design
//!
//! - **AES-256-CTR**: 16 blocks (256 bytes, 8 YMM registers) per iteration to saturate both
//!   256-bit VAES pipes without spilling YMM registers. In batch calls (`seal_batch`, `open_batch`,
//!   `open_into_batch`), `J0` tag-mask blocks and `< 256`-byte packet tails across up to 8 packets
//!   are packed into full 16-block (8-YMM) VAES rounds.
//! - **GHASH**: 16 precomputed powers `H_bar^1..H_bar^16` packed as 8 YMM pairs (one Montgomery
//!   reduction per 256 bytes). Batch calls interleave pairs of packets through 16-block GHASH so
//!   the two independent `y` accumulators hide the cross-lane fold and Montgomery reduction
//!   latency while sharing `H_bar` loads.

use core::arch::x86_64::*;
use core::fmt;

use crate::aead::AeadError;
use crate::util::{ct_eq, zeroize};

use super::super::{KEY_LEN, NONCE_LEN, OpenIntoPacket, OpenPacket, SealPacket, TAG_LEN};
use super::x86_aesni::{
    ctr_bswap_mask, expand_key_ni, finalize_tag, ghash_mul_single, ghash_poly, init_ctr, load16,
    mont_reduce, precompute_h_powers, store16,
};

/// Pre-expanded AVX2 + VAES + VPCLMULQDQ key state.
pub(crate) struct VaesKey {
    /// 15 AES-256 round keys, each broadcast to both 128-bit lanes (low lane is the 128-bit rk).
    rk256: [__m256i; 15],
    h_pow: [__m128i; 8],
    h_xor: [__m128i; 8],
    /// Pairs `(H_bar^{16-2i}, H_bar^{15-2i})` packed as `[lo128, hi128]` for 16-block VPCLMULQDQ.
    /// Slice `[4..8]` holds `(H_bar^8, H_bar^7) .. (H_bar^2, H_bar^1)` for 8-block VPCLMULQDQ.
    h_pow256: [__m256i; 8],
    /// Corresponding `lo^hi` Karatsuba masks for each pair in `h_pow256`.
    h_xor256: [__m256i; 8],
}

impl fmt::Debug for VaesKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaesKey").finish_non_exhaustive()
    }
}

impl Drop for VaesKey {
    fn drop(&mut self) {
        // SAFETY: SSE2 is baseline on x86_64; zeroing `[__m256i]` via byte slice avoids needing
        // AVX in `Drop` (even though `VaesKey` is only constructed on AVX2 CPUs).
        let z128 = unsafe { _mm_setzero_si128() };
        for v in self.h_pow.iter_mut() {
            *v = z128;
        }
        for v in self.h_xor.iter_mut() {
            *v = z128;
        }
        // SAFETY: `self.rk256`, `self.h_pow256`, `self.h_xor256` are plain POD SIMD arrays owned
        // mutably by `self`; overwriting their bytes with zeros is always valid.
        unsafe {
            core::ptr::write_bytes(self.rk256.as_mut_ptr(), 0, self.rk256.len());
            core::ptr::write_bytes(self.h_pow256.as_mut_ptr(), 0, self.h_pow256.len());
            core::ptr::write_bytes(self.h_xor256.as_mut_ptr(), 0, self.h_xor256.len());
        }
        core::hint::black_box(&mut self.rk256);
        core::hint::black_box(&mut self.h_pow);
        core::hint::black_box(&mut self.h_xor);
        core::hint::black_box(&mut self.h_pow256);
        core::hint::black_box(&mut self.h_xor256);
    }
}

#[inline]
#[target_feature(enable = "avx2")]
fn load32(src: &[u8; 32]) -> __m256i {
    // SAFETY: `src` is a valid 32-byte array; `_mm256_loadu_si256` has no alignment requirement.
    unsafe { _mm256_loadu_si256(src.as_ptr().cast::<__m256i>()) }
}

#[inline]
#[target_feature(enable = "avx2")]
fn store32(dst: &mut [u8; 32], v: __m256i) {
    // SAFETY: `dst` is a valid mutable 32-byte array; `_mm256_storeu_si256` has no alignment requirement.
    unsafe { _mm256_storeu_si256(dst.as_mut_ptr().cast::<__m256i>(), v) }
}

#[inline]
#[target_feature(enable = "avx2")]
fn bswap_mask256() -> __m256i {
    _mm256_setr_epi8(
        15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, //
        15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
    )
}

#[inline]
#[target_feature(enable = "avx2")]
fn ctr_bswap_mask256() -> __m256i {
    _mm256_setr_epi8(
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12, //
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12,
    )
}

#[inline]
#[target_feature(enable = "avx2")]
fn fold256(v: __m256i) -> __m128i {
    _mm_xor_si128(_mm256_castsi256_si128(v), _mm256_extracti128_si256::<1>(v))
}

#[inline]
#[target_feature(enable = "avx2,vpclmulqdq")]
fn karatsuba_acc256(
    lo: &mut __m256i,
    mid: &mut __m256i,
    hi: &mut __m256i,
    x: __m256i,
    h: __m256i,
    h_xor: __m256i,
) {
    *lo = _mm256_xor_si256(*lo, _mm256_clmulepi64_epi128::<0x00>(x, h));
    *hi = _mm256_xor_si256(*hi, _mm256_clmulepi64_epi128::<0x11>(x, h));
    let xx = _mm256_xor_si256(x, _mm256_shuffle_epi32::<0x4E>(x));
    *mid = _mm256_xor_si256(*mid, _mm256_clmulepi64_epi128::<0x00>(xx, h_xor));
}

#[inline]
#[target_feature(enable = "avx2,pclmulqdq")]
fn karatsuba_reduce256(lo256: __m256i, mid256: __m256i, hi256: __m256i, poly: __m128i) -> __m128i {
    let lo = fold256(lo256);
    let hi = fold256(hi256);
    let mid = _mm_xor_si128(fold256(mid256), _mm_xor_si128(lo, hi));
    let lo = _mm_xor_si128(lo, _mm_slli_si128::<8>(mid));
    let hi = _mm_xor_si128(hi, _mm_srli_si128::<8>(mid));
    mont_reduce(lo, hi, poly)
}

/// Absorbs 16 blocks (256 bytes) with one VPCLMULQDQ Karatsuba reduction.
#[inline]
#[target_feature(enable = "avx2,vpclmulqdq,pclmulqdq")]
fn ghash_16blocks_vaes(
    y: __m128i,
    chunk: &[u8; 256],
    h_pow256: &[__m256i; 8],
    h_xor256: &[__m256i; 8],
    bswap256: __m256i,
    poly: __m128i,
) -> __m128i {
    let raw = chunk.as_chunks::<32>().0;
    let p0 = _mm256_xor_si256(
        _mm256_shuffle_epi8(load32(&raw[0]), bswap256),
        _mm256_zextsi128_si256(y),
    );
    let mut lo = _mm256_clmulepi64_epi128::<0x00>(p0, h_pow256[0]);
    let mut hi = _mm256_clmulepi64_epi128::<0x11>(p0, h_pow256[0]);
    let p0x = _mm256_xor_si256(p0, _mm256_shuffle_epi32::<0x4E>(p0));
    let mut mid = _mm256_clmulepi64_epi128::<0x00>(p0x, h_xor256[0]);

    for i in 1..8 {
        let p = _mm256_shuffle_epi8(load32(&raw[i]), bswap256);
        karatsuba_acc256(&mut lo, &mut mid, &mut hi, p, h_pow256[i], h_xor256[i]);
    }
    karatsuba_reduce256(lo, mid, hi, poly)
}

/// Absorbs 8 blocks (128 bytes) using `h_pow256[4..8]` (`H_bar^8..H_bar^1`).
#[inline]
#[target_feature(enable = "avx2,vpclmulqdq,pclmulqdq")]
fn ghash_8blocks_vaes(
    y: __m128i,
    chunk: &[u8; 128],
    h_pow256: &[__m256i; 8],
    h_xor256: &[__m256i; 8],
    bswap256: __m256i,
    poly: __m128i,
) -> __m128i {
    let raw = chunk.as_chunks::<32>().0;
    let p0 = _mm256_xor_si256(
        _mm256_shuffle_epi8(load32(&raw[0]), bswap256),
        _mm256_zextsi128_si256(y),
    );
    let mut lo = _mm256_clmulepi64_epi128::<0x00>(p0, h_pow256[4]);
    let mut hi = _mm256_clmulepi64_epi128::<0x11>(p0, h_pow256[4]);
    let p0x = _mm256_xor_si256(p0, _mm256_shuffle_epi32::<0x4E>(p0));
    let mut mid = _mm256_clmulepi64_epi128::<0x00>(p0x, h_xor256[4]);

    for i in 1..4 {
        let p = _mm256_shuffle_epi8(load32(&raw[i]), bswap256);
        karatsuba_acc256(
            &mut lo,
            &mut mid,
            &mut hi,
            p,
            h_pow256[4 + i],
            h_xor256[4 + i],
        );
    }
    karatsuba_reduce256(lo, mid, hi, poly)
}

#[target_feature(enable = "avx2,vpclmulqdq,pclmulqdq,ssse3")]
fn ghash_absorb_slice_vaes(
    mut y: __m128i,
    data: &[u8],
    h_pow: &[__m128i; 8],
    h_xor: &[__m128i; 8],
    h_pow256: &[__m256i; 8],
    h_xor256: &[__m256i; 8],
) -> __m128i {
    let bswap256 = bswap_mask256();
    let poly = ghash_poly();

    let (chunks256, rem) = data.as_chunks::<256>();
    for chunk in chunks256 {
        y = ghash_16blocks_vaes(y, chunk, h_pow256, h_xor256, bswap256, poly);
    }

    let (chunks128, rem) = rem.as_chunks::<128>();
    for chunk in chunks128 {
        y = ghash_8blocks_vaes(y, chunk, h_pow256, h_xor256, bswap256, poly);
    }

    if !rem.is_empty() {
        y = super::x86_aesni::ghash_absorb_slice(y, rem, h_pow, h_xor);
    }
    y
}

/// Absorbs `data0` into `y0` and `data1` into `y1` simultaneously, interleaving 16-block
/// VPCLMULQDQ Karatsuba accumulations and Montgomery reductions to hide `y`'s loop-carried
/// dependency latency and share `h_pow256` loads.
#[target_feature(enable = "avx2,vpclmulqdq,pclmulqdq,ssse3")]
fn ghash_absorb_2pkt_vaes(
    key: &VaesKey,
    mut y0: __m128i,
    data0: &[u8],
    mut y1: __m128i,
    data1: &[u8],
) -> (__m128i, __m128i) {
    let h_pow = &key.h_pow;
    let h_xor = &key.h_xor;
    let h_pow256 = &key.h_pow256;
    let h_xor256 = &key.h_xor256;
    let bswap256 = bswap_mask256();
    let poly = ghash_poly();

    let (c0_256, r0) = data0.as_chunks::<256>();
    let (c1_256, r1) = data1.as_chunks::<256>();
    let paired = c0_256.len().min(c1_256.len());

    for (ch0, ch1) in c0_256[..paired].iter().zip(&c1_256[..paired]) {
        let raw0 = ch0.as_chunks::<32>().0;
        let raw1 = ch1.as_chunks::<32>().0;

        let h0 = h_pow256[0];
        let hx0 = h_xor256[0];
        let p0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(load32(&raw0[0]), bswap256),
            _mm256_zextsi128_si256(y0),
        );
        let q0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(load32(&raw1[0]), bswap256),
            _mm256_zextsi128_si256(y1),
        );
        let mut lo0 = _mm256_clmulepi64_epi128::<0x00>(p0, h0);
        let mut lo1 = _mm256_clmulepi64_epi128::<0x00>(q0, h0);
        let mut hi0 = _mm256_clmulepi64_epi128::<0x11>(p0, h0);
        let mut hi1 = _mm256_clmulepi64_epi128::<0x11>(q0, h0);
        let p0x = _mm256_xor_si256(p0, _mm256_shuffle_epi32::<0x4E>(p0));
        let q0x = _mm256_xor_si256(q0, _mm256_shuffle_epi32::<0x4E>(q0));
        let mut mid0 = _mm256_clmulepi64_epi128::<0x00>(p0x, hx0);
        let mut mid1 = _mm256_clmulepi64_epi128::<0x00>(q0x, hx0);

        for i in 1..8 {
            let hk = h_pow256[i];
            let hxk = h_xor256[i];
            let p = _mm256_shuffle_epi8(load32(&raw0[i]), bswap256);
            let q = _mm256_shuffle_epi8(load32(&raw1[i]), bswap256);
            karatsuba_acc256(&mut lo0, &mut mid0, &mut hi0, p, hk, hxk);
            karatsuba_acc256(&mut lo1, &mut mid1, &mut hi1, q, hk, hxk);
        }

        // Interleaved fold + Karatsuba combine + Montgomery reduction for both chains.
        let lo0_128 = fold256(lo0);
        let lo1_128 = fold256(lo1);
        let hi0_128 = fold256(hi0);
        let hi1_128 = fold256(hi1);
        let m0 = _mm_xor_si128(fold256(mid0), _mm_xor_si128(lo0_128, hi0_128));
        let m1 = _mm_xor_si128(fold256(mid1), _mm_xor_si128(lo1_128, hi1_128));
        let lo0_128 = _mm_xor_si128(lo0_128, _mm_slli_si128::<8>(m0));
        let lo1_128 = _mm_xor_si128(lo1_128, _mm_slli_si128::<8>(m1));
        let hi0_128 = _mm_xor_si128(hi0_128, _mm_srli_si128::<8>(m0));
        let hi1_128 = _mm_xor_si128(hi1_128, _mm_srli_si128::<8>(m1));

        let a0 = _mm_clmulepi64_si128::<0x10>(lo0_128, poly);
        let a1 = _mm_clmulepi64_si128::<0x10>(lo1_128, poly);
        let l0 = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo0_128), a0);
        let l1 = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo1_128), a1);
        let b0 = _mm_clmulepi64_si128::<0x10>(l0, poly);
        let b1 = _mm_clmulepi64_si128::<0x10>(l1, poly);
        y0 = _mm_xor_si128(_mm_xor_si128(hi0_128, _mm_shuffle_epi32::<0x4E>(l0)), b0);
        y1 = _mm_xor_si128(_mm_xor_si128(hi1_128, _mm_shuffle_epi32::<0x4E>(l1)), b1);
    }

    for ch0 in &c0_256[paired..] {
        y0 = ghash_16blocks_vaes(y0, ch0, h_pow256, h_xor256, bswap256, poly);
    }
    for ch1 in &c1_256[paired..] {
        y1 = ghash_16blocks_vaes(y1, ch1, h_pow256, h_xor256, bswap256, poly);
    }

    let (c0_128, r0) = r0.as_chunks::<128>();
    let (c1_128, r1) = r1.as_chunks::<128>();
    if let (Some(ch0), Some(ch1)) = (c0_128.first(), c1_128.first()) {
        let raw0 = ch0.as_chunks::<32>().0;
        let raw1 = ch1.as_chunks::<32>().0;
        let h0 = h_pow256[4];
        let hx0 = h_xor256[4];
        let p0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(load32(&raw0[0]), bswap256),
            _mm256_zextsi128_si256(y0),
        );
        let q0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(load32(&raw1[0]), bswap256),
            _mm256_zextsi128_si256(y1),
        );
        let mut lo0 = _mm256_clmulepi64_epi128::<0x00>(p0, h0);
        let mut lo1 = _mm256_clmulepi64_epi128::<0x00>(q0, h0);
        let mut hi0 = _mm256_clmulepi64_epi128::<0x11>(p0, h0);
        let mut hi1 = _mm256_clmulepi64_epi128::<0x11>(q0, h0);
        let p0x = _mm256_xor_si256(p0, _mm256_shuffle_epi32::<0x4E>(p0));
        let q0x = _mm256_xor_si256(q0, _mm256_shuffle_epi32::<0x4E>(q0));
        let mut mid0 = _mm256_clmulepi64_epi128::<0x00>(p0x, hx0);
        let mut mid1 = _mm256_clmulepi64_epi128::<0x00>(q0x, hx0);
        for i in 1..4 {
            let hk = h_pow256[4 + i];
            let hxk = h_xor256[4 + i];
            let p = _mm256_shuffle_epi8(load32(&raw0[i]), bswap256);
            let q = _mm256_shuffle_epi8(load32(&raw1[i]), bswap256);
            karatsuba_acc256(&mut lo0, &mut mid0, &mut hi0, p, hk, hxk);
            karatsuba_acc256(&mut lo1, &mut mid1, &mut hi1, q, hk, hxk);
        }
        let lo0_128 = fold256(lo0);
        let lo1_128 = fold256(lo1);
        let hi0_128 = fold256(hi0);
        let hi1_128 = fold256(hi1);
        let m0 = _mm_xor_si128(fold256(mid0), _mm_xor_si128(lo0_128, hi0_128));
        let m1 = _mm_xor_si128(fold256(mid1), _mm_xor_si128(lo1_128, hi1_128));
        let lo0_128 = _mm_xor_si128(lo0_128, _mm_slli_si128::<8>(m0));
        let lo1_128 = _mm_xor_si128(lo1_128, _mm_slli_si128::<8>(m1));
        let hi0_128 = _mm_xor_si128(hi0_128, _mm_srli_si128::<8>(m0));
        let hi1_128 = _mm_xor_si128(hi1_128, _mm_srli_si128::<8>(m1));

        let a0 = _mm_clmulepi64_si128::<0x10>(lo0_128, poly);
        let a1 = _mm_clmulepi64_si128::<0x10>(lo1_128, poly);
        let l0 = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo0_128), a0);
        let l1 = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo1_128), a1);
        let b0 = _mm_clmulepi64_si128::<0x10>(l0, poly);
        let b1 = _mm_clmulepi64_si128::<0x10>(l1, poly);
        y0 = _mm_xor_si128(_mm_xor_si128(hi0_128, _mm_shuffle_epi32::<0x4E>(l0)), b0);
        y1 = _mm_xor_si128(_mm_xor_si128(hi1_128, _mm_shuffle_epi32::<0x4E>(l1)), b1);
    } else {
        for ch0 in c0_128 {
            y0 = ghash_8blocks_vaes(y0, ch0, h_pow256, h_xor256, bswap256, poly);
        }
        for ch1 in c1_128 {
            y1 = ghash_8blocks_vaes(y1, ch1, h_pow256, h_xor256, bswap256, poly);
        }
    }

    if !r0.is_empty() {
        y0 = super::x86_aesni::ghash_absorb_slice(y0, r0, h_pow, h_xor);
    }
    if !r1.is_empty() {
        y1 = super::x86_aesni::ghash_absorb_slice(y1, r1, h_pow, h_xor);
    }
    (y0, y1)
}

/// Encrypts 16 arbitrary 128-bit blocks in place across 8 YMM registers.
#[inline]
#[target_feature(enable = "avx2,vaes")]
fn vaes_encrypt_16_in_place(rk256: &[__m256i; 15], blocks: &mut [__m128i; 16]) {
    let r0 = rk256[0];
    let last = rk256[14];
    let mut s = [
        _mm256_xor_si256(_mm256_set_m128i(blocks[1], blocks[0]), r0),
        _mm256_xor_si256(_mm256_set_m128i(blocks[3], blocks[2]), r0),
        _mm256_xor_si256(_mm256_set_m128i(blocks[5], blocks[4]), r0),
        _mm256_xor_si256(_mm256_set_m128i(blocks[7], blocks[6]), r0),
        _mm256_xor_si256(_mm256_set_m128i(blocks[9], blocks[8]), r0),
        _mm256_xor_si256(_mm256_set_m128i(blocks[11], blocks[10]), r0),
        _mm256_xor_si256(_mm256_set_m128i(blocks[13], blocks[12]), r0),
        _mm256_xor_si256(_mm256_set_m128i(blocks[15], blocks[14]), r0),
    ];
    for &k in &rk256[1..14] {
        for slot in &mut s {
            *slot = _mm256_aesenc_epi128(*slot, k);
        }
    }
    for slot in &mut s {
        *slot = _mm256_aesenclast_epi128(*slot, last);
    }
    for i in 0..8 {
        blocks[2 * i] = _mm256_castsi256_si128(s[i]);
        blocks[2 * i + 1] = _mm256_extracti128_si256::<1>(s[i]);
    }
}

/// Encrypts `1..=8` 128-bit blocks in parallel using 1, 2, or 4 256-bit VAES lanes.
#[inline]
#[target_feature(enable = "avx2,vaes")]
fn vaes_encrypt_up_to_8(rk256: &[__m256i; 15], blocks: &[__m128i; 8], n: usize) -> [__m128i; 8] {
    debug_assert!((1..=8).contains(&n));
    let r0 = rk256[0];
    let last = rk256[14];
    let mut out = [_mm_setzero_si128(); 8];
    if n <= 2 {
        let mut s0 = _mm256_xor_si256(_mm256_set_m128i(blocks[1], blocks[0]), r0);
        for &k in &rk256[1..14] {
            s0 = _mm256_aesenc_epi128(s0, k);
        }
        s0 = _mm256_aesenclast_epi128(s0, last);
        out[0] = _mm256_castsi256_si128(s0);
        out[1] = _mm256_extracti128_si256::<1>(s0);
    } else if n <= 4 {
        let mut s = [
            _mm256_xor_si256(_mm256_set_m128i(blocks[1], blocks[0]), r0),
            _mm256_xor_si256(_mm256_set_m128i(blocks[3], blocks[2]), r0),
        ];
        for &k in &rk256[1..14] {
            s[0] = _mm256_aesenc_epi128(s[0], k);
            s[1] = _mm256_aesenc_epi128(s[1], k);
        }
        s[0] = _mm256_aesenclast_epi128(s[0], last);
        s[1] = _mm256_aesenclast_epi128(s[1], last);
        out[0] = _mm256_castsi256_si128(s[0]);
        out[1] = _mm256_extracti128_si256::<1>(s[0]);
        out[2] = _mm256_castsi256_si128(s[1]);
        out[3] = _mm256_extracti128_si256::<1>(s[1]);
    } else {
        let mut s = [
            _mm256_xor_si256(_mm256_set_m128i(blocks[1], blocks[0]), r0),
            _mm256_xor_si256(_mm256_set_m128i(blocks[3], blocks[2]), r0),
            _mm256_xor_si256(_mm256_set_m128i(blocks[5], blocks[4]), r0),
            _mm256_xor_si256(_mm256_set_m128i(blocks[7], blocks[6]), r0),
        ];
        for &k in &rk256[1..14] {
            for slot in &mut s {
                *slot = _mm256_aesenc_epi128(*slot, k);
            }
        }
        for slot in &mut s {
            *slot = _mm256_aesenclast_epi128(*slot, last);
        }
        for i in 0..4 {
            out[2 * i] = _mm256_castsi256_si128(s[i]);
            out[2 * i + 1] = _mm256_extracti128_si256::<1>(s[i]);
        }
    }
    out
}

/// Encrypts `blocks[..n]` in place in full 16-block (8-YMM) strides, finishing the tail in one
/// parallel VAES pass.
#[inline]
#[target_feature(enable = "avx2,vaes")]
fn vaes_encrypt_slice_in_place(rk256: &[__m256i; 15], blocks: &mut [__m128i]) {
    let (chunks16, rem) = blocks.as_chunks_mut::<16>();
    for chunk in chunks16 {
        vaes_encrypt_16_in_place(rk256, chunk);
    }
    let n = rem.len();
    if n == 0 {
        return;
    }
    if n <= 8 {
        let mut tmp = [_mm_setzero_si128(); 8];
        tmp[..n].copy_from_slice(rem);
        let enc = vaes_encrypt_up_to_8(rk256, &tmp, n);
        rem.copy_from_slice(&enc[..n]);
    } else {
        let mut tmp = [_mm_setzero_si128(); 16];
        tmp[..n].copy_from_slice(rem);
        vaes_encrypt_16_in_place(rk256, &mut tmp);
        rem.copy_from_slice(&tmp[..n]);
    }
}

/// Runs 16-block (8-YMM) VAES-CTR over every full 256-byte chunk of `buf`, returning the
/// remaining `< 256`-byte slice and the next counter block (in LE-counter form).
#[inline]
#[target_feature(enable = "avx2,vaes,ssse3")]
fn ctr_xor_256_chunks<'a>(
    rk256: &[__m256i; 15],
    nonce: &[u8; NONCE_LEN],
    buf: &'a mut [u8],
) -> (&'a mut [u8], __m128i) {
    let ctr_bswap256 = ctr_bswap_mask256();
    let one = _mm_set_epi32(1, 0, 0, 0);
    let two256 = _mm256_set_epi32(2, 0, 0, 0, 2, 0, 0, 0);

    let c0 = init_ctr(nonce, 2);
    let c1 = _mm_add_epi32(c0, one);
    let mut ctr256 = _mm256_set_m128i(c1, c0);

    let (chunks256, rem) = buf.as_chunks_mut::<256>();
    for chunk in chunks256 {
        let mut s = [_mm256_setzero_si256(); 8];
        let mut c = ctr256;
        let r0 = rk256[0];
        for slot in &mut s {
            *slot = _mm256_xor_si256(_mm256_shuffle_epi8(c, ctr_bswap256), r0);
            c = _mm256_add_epi32(c, two256);
        }
        ctr256 = c;

        for &k in &rk256[1..14] {
            for slot in &mut s {
                *slot = _mm256_aesenc_epi128(*slot, k);
            }
        }
        let last = rk256[14];
        for slot in &mut s {
            *slot = _mm256_aesenclast_epi128(*slot, last);
        }

        for (dst, &k) in chunk.as_chunks_mut::<32>().0.iter_mut().zip(s.iter()) {
            store32(dst, _mm256_xor_si256(load32(dst), k));
        }
    }
    (rem, _mm256_castsi256_si128(ctr256))
}

/// Runs 16-block (8-YMM) VAES-CTR from `src` into `dst` over every full 256-byte chunk, returning
/// the remaining `< 256`-byte slices and the next counter block (in LE-counter form).
#[inline]
#[target_feature(enable = "avx2,vaes,ssse3")]
fn ctr_xor_256_chunks_into<'a, 'b>(
    rk256: &[__m256i; 15],
    nonce: &[u8; NONCE_LEN],
    src: &'a [u8],
    dst: &'b mut [u8],
) -> (&'a [u8], &'b mut [u8], __m128i) {
    let ctr_bswap256 = ctr_bswap_mask256();
    let one = _mm_set_epi32(1, 0, 0, 0);
    let two256 = _mm256_set_epi32(2, 0, 0, 0, 2, 0, 0, 0);

    let c0 = init_ctr(nonce, 2);
    let c1 = _mm_add_epi32(c0, one);
    let mut ctr256 = _mm256_set_m128i(c1, c0);

    let (d256, drem) = dst.as_chunks_mut::<256>();
    let (s256, srem) = src.as_chunks::<256>();
    for (dchunk, schunk) in d256.iter_mut().zip(s256) {
        let mut s = [_mm256_setzero_si256(); 8];
        let mut c = ctr256;
        let r0 = rk256[0];
        for slot in &mut s {
            *slot = _mm256_xor_si256(_mm256_shuffle_epi8(c, ctr_bswap256), r0);
            c = _mm256_add_epi32(c, two256);
        }
        ctr256 = c;

        for &k in &rk256[1..14] {
            for slot in &mut s {
                *slot = _mm256_aesenc_epi128(*slot, k);
            }
        }
        let last = rk256[14];
        for slot in &mut s {
            *slot = _mm256_aesenclast_epi128(*slot, last);
        }

        let (dq, _) = dchunk.as_chunks_mut::<32>();
        let (sq, _) = schunk.as_chunks::<32>();
        for ((d, sb), &k) in dq.iter_mut().zip(sq).zip(s.iter()) {
            store32(d, _mm256_xor_si256(load32(sb), k));
        }
    }
    (srem, drem, _mm256_castsi256_si128(ctr256))
}

/// XORs `rem` (length `< 256`) in place with precomputed keystream blocks `ks`.
#[inline]
#[target_feature(enable = "sse2")]
fn apply_ks_in_place(rem: &mut [u8], ks: &[__m128i]) {
    let (full, tail) = rem.as_chunks_mut::<16>();
    for (d, &k) in full.iter_mut().zip(ks.iter()) {
        store16(d, _mm_xor_si128(load16(d), k));
    }
    if !tail.is_empty() {
        let mut ks_bytes = [0u8; 16];
        store16(&mut ks_bytes, ks[full.len()]);
        for (d, s) in tail.iter_mut().zip(ks_bytes.iter()) {
            *d ^= *s;
        }
        zeroize(&mut ks_bytes);
    }
}

/// XORs `src` into `dst` (same length `< 256`) with precomputed keystream blocks `ks`.
#[inline]
#[target_feature(enable = "sse2")]
fn apply_ks_into(src: &[u8], dst: &mut [u8], ks: &[__m128i]) {
    let (dfull, dtail) = dst.as_chunks_mut::<16>();
    let (sfull, stail) = src.as_chunks::<16>();
    for ((d, sb), &k) in dfull.iter_mut().zip(sfull).zip(ks.iter()) {
        store16(d, _mm_xor_si128(load16(sb), k));
    }
    if !dtail.is_empty() {
        let mut ks_bytes = [0u8; 16];
        store16(&mut ks_bytes, ks[dfull.len()]);
        for ((d, sb), k) in dtail.iter_mut().zip(stail).zip(ks_bytes.iter()) {
            *d = *sb ^ *k;
        }
        zeroize(&mut ks_bytes);
    }
}

/// Loads `J0 = nonce || be32(1)` as a 128-bit block.
#[inline]
#[target_feature(enable = "sse2")]
fn j0_block(nonce: &[u8; NONCE_LEN]) -> __m128i {
    let mut j0 = [0u8; 16];
    j0[..NONCE_LEN].copy_from_slice(nonce);
    j0[15] = 1;
    load16(&j0)
}

/// Zeroes a stack slice of `__m128i` keystream blocks.
#[inline]
fn zeroize_blocks(blocks: &mut [__m128i]) {
    // SAFETY: `__m128i` is plain POD data; overwriting its bytes with zeros is always valid.
    unsafe {
        core::ptr::write_bytes(blocks.as_mut_ptr(), 0, blocks.len());
    }
    core::hint::black_box(blocks);
}

/// Runs 16-block (8-YMM) VAES-CTR + parallel tail (including `J0` when `with_j0` is `Some`)
/// over `buf`. Returns `E_K(J0)` if `with_j0` was `Some`.
#[inline]
#[target_feature(enable = "avx2,vaes,ssse3")]
fn ctr_xor_vaes_with_j0(
    rk256: &[__m256i; 15],
    nonce: &[u8; NONCE_LEN],
    buf: &mut [u8],
    j0: Option<__m128i>,
) -> __m128i {
    let ctr_bswap = ctr_bswap_mask();
    let one = _mm_set_epi32(1, 0, 0, 0);
    let (rem, mut ctr) = ctr_xor_256_chunks(rk256, nonce, buf);
    let n_tail = rem.len().div_ceil(16);
    let mut blks = [_mm_setzero_si128(); 17];
    let mut total = 0usize;
    if let Some(j0v) = j0 {
        blks[0] = j0v;
        total = 1;
    }
    let tail_off = total;
    for b in blks[tail_off..tail_off + n_tail].iter_mut() {
        *b = _mm_shuffle_epi8(ctr, ctr_bswap);
        ctr = _mm_add_epi32(ctr, one);
    }
    total += n_tail;
    if total > 0 {
        if total <= 16 {
            vaes_encrypt_slice_in_place(rk256, &mut blks[..total]);
        } else {
            // `j0` + 16 tail blocks (241..=255 B remainder): encrypt the 16 tail blocks in 8 YMM,
            // plus `j0` in 1 YMM.
            vaes_encrypt_slice_in_place(rk256, &mut blks[..16]);
            vaes_encrypt_slice_in_place(rk256, &mut blks[16..17]);
        }
        if n_tail > 0 {
            apply_ks_in_place(rem, &blks[tail_off..tail_off + n_tail]);
        }
        let e_j0 = if j0.is_some() {
            blks[0]
        } else {
            _mm_setzero_si128()
        };
        zeroize_blocks(&mut blks[..total]);
        e_j0
    } else {
        _mm_setzero_si128()
    }
}

/// Runs 16-block (8-YMM) VAES-CTR from `src` into `dst` (same length).
#[target_feature(enable = "avx2,vaes,ssse3")]
fn ctr_xor_vaes_into(rk256: &[__m256i; 15], nonce: &[u8; NONCE_LEN], src: &[u8], dst: &mut [u8]) {
    let ctr_bswap = ctr_bswap_mask();
    let one = _mm_set_epi32(1, 0, 0, 0);
    let (srem, drem, mut ctr) = ctr_xor_256_chunks_into(rk256, nonce, src, dst);
    let n_tail = srem.len().div_ceil(16);
    if n_tail > 0 {
        let mut blks = [_mm_setzero_si128(); 16];
        for b in blks[..n_tail].iter_mut() {
            *b = _mm_shuffle_epi8(ctr, ctr_bswap);
            ctr = _mm_add_epi32(ctr, one);
        }
        vaes_encrypt_slice_in_place(rk256, &mut blks[..n_tail]);
        apply_ks_into(srem, drem, &blks[..n_tail]);
        zeroize_blocks(&mut blks[..n_tail]);
    }
}

/// Encrypts a single 128-bit block using the low 128-bit lanes of `rk256`.
#[inline]
#[target_feature(enable = "avx2,aes")]
fn aes_encrypt_block_from_256(rk256: &[__m256i; 15], mut s: __m128i) -> __m128i {
    s = _mm_xor_si128(s, _mm256_castsi256_si128(rk256[0]));
    for &k in &rk256[1..14] {
        s = _mm_aesenc_si128(s, _mm256_castsi256_si128(k));
    }
    _mm_aesenclast_si128(s, _mm256_castsi256_si128(rk256[14]))
}

#[inline]
#[target_feature(enable = "avx2,aes")]
fn tag_mask_from_256(rk256: &[__m256i; 15], nonce: &[u8; NONCE_LEN]) -> __m128i {
    aes_encrypt_block_from_256(rk256, j0_block(nonce))
}

impl VaesKey {
    #[target_feature(enable = "avx2,vaes,vpclmulqdq,aes,pclmulqdq,ssse3")]
    pub(crate) fn new(key: &[u8; KEY_LEN]) -> Self {
        let mut rk = expand_key_ni(key);
        let mut rk256 = [_mm256_setzero_si256(); 15];
        for i in 0..15 {
            rk256[i] = _mm256_broadcastsi128_si256(rk[i]);
        }
        let (h_pow, h_xor) = precompute_h_powers(&rk);
        let poly = ghash_poly();
        let mut h_pow_hi = [_mm_setzero_si128(); 8];
        let mut h_xor_hi = [_mm_setzero_si128(); 8];
        for i in 0..8 {
            let hi = ghash_mul_single(h_pow[i], h_pow[7], h_xor[7], poly);
            h_pow_hi[i] = hi;
            h_xor_hi[i] = _mm_xor_si128(hi, _mm_shuffle_epi32::<0x4E>(hi));
        }
        let h_pow256 = [
            _mm256_set_m128i(h_pow_hi[6], h_pow_hi[7]),
            _mm256_set_m128i(h_pow_hi[4], h_pow_hi[5]),
            _mm256_set_m128i(h_pow_hi[2], h_pow_hi[3]),
            _mm256_set_m128i(h_pow_hi[0], h_pow_hi[1]),
            _mm256_set_m128i(h_pow[6], h_pow[7]),
            _mm256_set_m128i(h_pow[4], h_pow[5]),
            _mm256_set_m128i(h_pow[2], h_pow[3]),
            _mm256_set_m128i(h_pow[0], h_pow[1]),
        ];
        let h_xor256 = [
            _mm256_set_m128i(h_xor_hi[6], h_xor_hi[7]),
            _mm256_set_m128i(h_xor_hi[4], h_xor_hi[5]),
            _mm256_set_m128i(h_xor_hi[2], h_xor_hi[3]),
            _mm256_set_m128i(h_xor_hi[0], h_xor_hi[1]),
            _mm256_set_m128i(h_xor[6], h_xor[7]),
            _mm256_set_m128i(h_xor[4], h_xor[5]),
            _mm256_set_m128i(h_xor[2], h_xor[3]),
            _mm256_set_m128i(h_xor[0], h_xor[1]),
        ];
        zeroize_blocks(&mut rk);
        zeroize_blocks(&mut h_pow_hi);
        zeroize_blocks(&mut h_xor_hi);
        Self {
            rk256,
            h_pow,
            h_xor,
            h_pow256,
            h_xor256,
        }
    }

    #[target_feature(enable = "avx2,vaes,vpclmulqdq,aes,pclmulqdq,ssse3")]
    pub(crate) fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        let e_j0 = ctr_xor_vaes_with_j0(&self.rk256, nonce, buf, Some(j0_block(nonce)));
        let y = ghash_absorb_slice_vaes(
            _mm_setzero_si128(),
            aad,
            &self.h_pow,
            &self.h_xor,
            &self.h_pow256,
            &self.h_xor256,
        );
        let y = ghash_absorb_slice_vaes(
            y,
            buf,
            &self.h_pow,
            &self.h_xor,
            &self.h_pow256,
            &self.h_xor256,
        );
        finalize_tag(y, aad.len(), buf.len(), self.h_pow[0], self.h_xor[0], e_j0)
    }

    /// Seals a batch of packets under this key in L1D-friendly groups of up to 8:
    /// - Full 256-byte chunks run in 8-YMM (16-block) VAES-CTR.
    /// - All `J0` tag-mask blocks and `< 256`-byte tails across the group are packed into full
    ///   16-block (8-YMM) VAES rounds.
    /// - Ciphertext GHASH runs 2 packets at a time through 16-block VPCLMULQDQ.
    #[target_feature(enable = "avx2,vaes,vpclmulqdq,aes,pclmulqdq,ssse3")]
    pub(crate) fn seal_batch(&self, packets: &mut [SealPacket<'_>]) {
        const GROUP: usize = 8;
        let ctr_bswap = ctr_bswap_mask();
        let one = _mm_set_epi32(1, 0, 0, 0);

        for group in packets.chunks_mut(GROUP) {
            let g = group.len();
            // Up to 8 J0 blocks + 8 * 16 tail counter blocks = 136 blocks max.
            let mut blks = [_mm_setzero_si128(); GROUP * 17];
            let mut tail_off = [0usize; GROUP];
            let mut tail_cnt = [0usize; GROUP];
            for (k, pkt) in group.iter().enumerate() {
                blks[k] = j0_block(&pkt.nonce);
            }
            let mut total = g;
            for (k, pkt) in group.iter_mut().enumerate() {
                let (rem, mut ctr) = ctr_xor_256_chunks(&self.rk256, &pkt.nonce, pkt.buf);
                let n_tail = rem.len().div_ceil(16);
                tail_off[k] = total;
                tail_cnt[k] = n_tail;
                for b in blks[total..total + n_tail].iter_mut() {
                    *b = _mm_shuffle_epi8(ctr, ctr_bswap);
                    ctr = _mm_add_epi32(ctr, one);
                }
                total += n_tail;
            }
            vaes_encrypt_slice_in_place(&self.rk256, &mut blks[..total]);
            for (k, pkt) in group.iter_mut().enumerate() {
                let n_tail = tail_cnt[k];
                if n_tail > 0 {
                    let rem_start = pkt.buf.len() & !255;
                    let off = tail_off[k];
                    apply_ks_in_place(&mut pkt.buf[rem_start..], &blks[off..off + n_tail]);
                }
            }

            // Interleaved 2-packet 16-block GHASH while ciphertexts are hot in L1D.
            let mut k = 0;
            while k + 1 < g {
                let y0_aad = ghash_absorb_slice_vaes(
                    _mm_setzero_si128(),
                    group[k].aad,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                let y1_aad = ghash_absorb_slice_vaes(
                    _mm_setzero_si128(),
                    group[k + 1].aad,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                let (y0, y1) =
                    ghash_absorb_2pkt_vaes(self, y0_aad, group[k].buf, y1_aad, group[k + 1].buf);
                group[k].tag = finalize_tag(
                    y0,
                    group[k].aad.len(),
                    group[k].buf.len(),
                    self.h_pow[0],
                    self.h_xor[0],
                    blks[k],
                );
                group[k + 1].tag = finalize_tag(
                    y1,
                    group[k + 1].aad.len(),
                    group[k + 1].buf.len(),
                    self.h_pow[0],
                    self.h_xor[0],
                    blks[k + 1],
                );
                k += 2;
            }
            if k < g {
                let y = ghash_absorb_slice_vaes(
                    _mm_setzero_si128(),
                    group[k].aad,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                let y = ghash_absorb_slice_vaes(
                    y,
                    group[k].buf,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                group[k].tag = finalize_tag(
                    y,
                    group[k].aad.len(),
                    group[k].buf.len(),
                    self.h_pow[0],
                    self.h_xor[0],
                    blks[k],
                );
            }
            zeroize_blocks(&mut blks[..total]);
        }
    }

    /// [`Self::open_in_place`] from `ct` into `pt_out` (same length): GHASH reads `ct`, then CTR
    /// reads `ct` and writes `pt_out`, so the plaintext is written once and never copied.
    /// On a bad tag `pt_out` is zeroed.
    #[target_feature(enable = "avx2,vaes,vpclmulqdq,aes,pclmulqdq,ssse3")]
    pub(crate) fn open_into(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ct: &[u8],
        pt_out: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadError> {
        assert_eq!(ct.len(), pt_out.len(), "open_into length mismatch");
        let e_j0 = tag_mask_from_256(&self.rk256, nonce);
        let y = ghash_absorb_slice_vaes(
            _mm_setzero_si128(),
            aad,
            &self.h_pow,
            &self.h_xor,
            &self.h_pow256,
            &self.h_xor256,
        );
        let y = ghash_absorb_slice_vaes(
            y,
            ct,
            &self.h_pow,
            &self.h_xor,
            &self.h_pow256,
            &self.h_xor256,
        );
        let mut expected = finalize_tag(y, aad.len(), ct.len(), self.h_pow[0], self.h_xor[0], e_j0);
        let ok = ct_eq(&expected, tag);
        zeroize(&mut expected);
        if !ok {
            zeroize(pt_out);
            return Err(AeadError);
        }
        ctr_xor_vaes_into(&self.rk256, nonce, ct, pt_out);
        Ok(())
    }

    #[target_feature(enable = "avx2,vaes,vpclmulqdq,aes,pclmulqdq,ssse3")]
    pub(crate) fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadError> {
        let e_j0 = tag_mask_from_256(&self.rk256, nonce);
        let y = ghash_absorb_slice_vaes(
            _mm_setzero_si128(),
            aad,
            &self.h_pow,
            &self.h_xor,
            &self.h_pow256,
            &self.h_xor256,
        );
        let y = ghash_absorb_slice_vaes(
            y,
            buf,
            &self.h_pow,
            &self.h_xor,
            &self.h_pow256,
            &self.h_xor256,
        );
        let mut expected =
            finalize_tag(y, aad.len(), buf.len(), self.h_pow[0], self.h_xor[0], e_j0);
        let ok = ct_eq(&expected, tag);
        zeroize(&mut expected);
        if !ok {
            zeroize(buf);
            return Err(AeadError);
        }
        let _ = ctr_xor_vaes_with_j0(&self.rk256, nonce, buf, None);
        Ok(())
    }

    /// Opens a batch of packets in place, strictly authenticating each packet before decrypting:
    /// `E_K(J0)` masks are computed in parallel, GHASH runs 2 packets at a time in 16-block
    /// VPCLMULQDQ, and only verified packets are decrypted using 8-YMM VAES-CTR with packed tails.
    #[target_feature(enable = "avx2,vaes,vpclmulqdq,aes,pclmulqdq,ssse3")]
    pub(crate) fn open_batch(&self, packets: &mut [OpenPacket<'_>]) {
        const GROUP: usize = 8;
        let ctr_bswap = ctr_bswap_mask();
        let one = _mm_set_epi32(1, 0, 0, 0);

        for group in packets.chunks_mut(GROUP) {
            let g = group.len();
            let mut j0s = [_mm_setzero_si128(); GROUP];
            for (dst, pkt) in j0s.iter_mut().zip(group.iter()) {
                *dst = j0_block(&pkt.nonce);
            }
            let e_j0s = vaes_encrypt_up_to_8(&self.rk256, &j0s, g);

            // Step 1: authenticate every packet in the group before decrypting any of them.
            let mut k = 0;
            while k + 1 < g {
                let y0_aad = ghash_absorb_slice_vaes(
                    _mm_setzero_si128(),
                    group[k].aad,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                let y1_aad = ghash_absorb_slice_vaes(
                    _mm_setzero_si128(),
                    group[k + 1].aad,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                let (y0, y1) =
                    ghash_absorb_2pkt_vaes(self, y0_aad, group[k].buf, y1_aad, group[k + 1].buf);
                for (idx, y) in [(k, y0), (k + 1, y1)] {
                    let mut expected = finalize_tag(
                        y,
                        group[idx].aad.len(),
                        group[idx].buf.len(),
                        self.h_pow[0],
                        self.h_xor[0],
                        e_j0s[idx],
                    );
                    let ok = ct_eq(&expected, &group[idx].tag);
                    zeroize(&mut expected);
                    if ok {
                        group[idx].ok = true;
                    } else {
                        zeroize(group[idx].buf);
                        group[idx].ok = false;
                    }
                }
                k += 2;
            }
            if k < g {
                let y = ghash_absorb_slice_vaes(
                    _mm_setzero_si128(),
                    group[k].aad,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                let y = ghash_absorb_slice_vaes(
                    y,
                    group[k].buf,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                let mut expected = finalize_tag(
                    y,
                    group[k].aad.len(),
                    group[k].buf.len(),
                    self.h_pow[0],
                    self.h_xor[0],
                    e_j0s[k],
                );
                let ok = ct_eq(&expected, &group[k].tag);
                zeroize(&mut expected);
                if ok {
                    group[k].ok = true;
                } else {
                    zeroize(group[k].buf);
                    group[k].ok = false;
                }
            }

            // Step 2: decrypt only authenticated packets in 8-YMM VAES-CTR + packed tails.
            let mut blks = [_mm_setzero_si128(); GROUP * 16];
            let mut tail_off = [0usize; GROUP];
            let mut tail_cnt = [0usize; GROUP];
            let mut total = 0usize;
            for (k, pkt) in group.iter_mut().enumerate() {
                if !pkt.ok {
                    continue;
                }
                let (rem, mut ctr) = ctr_xor_256_chunks(&self.rk256, &pkt.nonce, pkt.buf);
                let n_tail = rem.len().div_ceil(16);
                tail_off[k] = total;
                tail_cnt[k] = n_tail;
                for b in blks[total..total + n_tail].iter_mut() {
                    *b = _mm_shuffle_epi8(ctr, ctr_bswap);
                    ctr = _mm_add_epi32(ctr, one);
                }
                total += n_tail;
            }
            if total > 0 {
                vaes_encrypt_slice_in_place(&self.rk256, &mut blks[..total]);
                for (k, pkt) in group.iter_mut().enumerate() {
                    let n_tail = tail_cnt[k];
                    if n_tail > 0 {
                        let rem_start = pkt.buf.len() & !255;
                        let off = tail_off[k];
                        apply_ks_in_place(&mut pkt.buf[rem_start..], &blks[off..off + n_tail]);
                    }
                }
                zeroize_blocks(&mut blks[..total]);
            }
        }
    }

    /// Like [`Self::open_batch`], decrypting each packet from `ct` directly into `pt_out`.
    #[target_feature(enable = "avx2,vaes,vpclmulqdq,aes,pclmulqdq,ssse3")]
    pub(crate) fn open_into_batch(&self, packets: &mut [OpenIntoPacket<'_>]) {
        const GROUP: usize = 8;
        let ctr_bswap = ctr_bswap_mask();
        let one = _mm_set_epi32(1, 0, 0, 0);

        for group in packets.chunks_mut(GROUP) {
            let g = group.len();
            let mut j0s = [_mm_setzero_si128(); GROUP];
            for (dst, pkt) in j0s.iter_mut().zip(group.iter()) {
                assert_eq!(
                    pkt.ct.len(),
                    pkt.pt_out.len(),
                    "open_into_batch length mismatch"
                );
                *dst = j0_block(&pkt.nonce);
            }
            let e_j0s = vaes_encrypt_up_to_8(&self.rk256, &j0s, g);

            let mut k = 0;
            while k + 1 < g {
                let y0_aad = ghash_absorb_slice_vaes(
                    _mm_setzero_si128(),
                    group[k].aad,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                let y1_aad = ghash_absorb_slice_vaes(
                    _mm_setzero_si128(),
                    group[k + 1].aad,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                let (y0, y1) =
                    ghash_absorb_2pkt_vaes(self, y0_aad, group[k].ct, y1_aad, group[k + 1].ct);
                for (idx, y) in [(k, y0), (k + 1, y1)] {
                    let mut expected = finalize_tag(
                        y,
                        group[idx].aad.len(),
                        group[idx].ct.len(),
                        self.h_pow[0],
                        self.h_xor[0],
                        e_j0s[idx],
                    );
                    let ok = ct_eq(&expected, &group[idx].tag);
                    zeroize(&mut expected);
                    if ok {
                        group[idx].ok = true;
                    } else {
                        zeroize(group[idx].pt_out);
                        group[idx].ok = false;
                    }
                }
                k += 2;
            }
            if k < g {
                let y = ghash_absorb_slice_vaes(
                    _mm_setzero_si128(),
                    group[k].aad,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                let y = ghash_absorb_slice_vaes(
                    y,
                    group[k].ct,
                    &self.h_pow,
                    &self.h_xor,
                    &self.h_pow256,
                    &self.h_xor256,
                );
                let mut expected = finalize_tag(
                    y,
                    group[k].aad.len(),
                    group[k].ct.len(),
                    self.h_pow[0],
                    self.h_xor[0],
                    e_j0s[k],
                );
                let ok = ct_eq(&expected, &group[k].tag);
                zeroize(&mut expected);
                if ok {
                    group[k].ok = true;
                } else {
                    zeroize(group[k].pt_out);
                    group[k].ok = false;
                }
            }

            let mut blks = [_mm_setzero_si128(); GROUP * 16];
            let mut tail_off = [0usize; GROUP];
            let mut tail_cnt = [0usize; GROUP];
            let mut total = 0usize;
            for (k, pkt) in group.iter_mut().enumerate() {
                if !pkt.ok {
                    continue;
                }
                let (srem, _, mut ctr) =
                    ctr_xor_256_chunks_into(&self.rk256, &pkt.nonce, pkt.ct, pkt.pt_out);
                let n_tail = srem.len().div_ceil(16);
                tail_off[k] = total;
                tail_cnt[k] = n_tail;
                for b in blks[total..total + n_tail].iter_mut() {
                    *b = _mm_shuffle_epi8(ctr, ctr_bswap);
                    ctr = _mm_add_epi32(ctr, one);
                }
                total += n_tail;
            }
            if total > 0 {
                vaes_encrypt_slice_in_place(&self.rk256, &mut blks[..total]);
                for (k, pkt) in group.iter_mut().enumerate() {
                    let n_tail = tail_cnt[k];
                    if n_tail > 0 {
                        let rem_start = pkt.ct.len() & !255;
                        let off = tail_off[k];
                        apply_ks_into(
                            &pkt.ct[rem_start..],
                            &mut pkt.pt_out[rem_start..],
                            &blks[off..off + n_tail],
                        );
                    }
                }
                zeroize_blocks(&mut blks[..total]);
            }
        }
    }
}
