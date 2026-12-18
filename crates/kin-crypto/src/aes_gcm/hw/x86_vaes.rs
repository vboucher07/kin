//! x86_64 AES-256-GCM using AVX2 + VAES + VPCLMULQDQ (256-bit YMM lanes, 2 blocks per register).
//!
//! Only called after confirming `avx2`, `vaes`, `vpclmulqdq`, `aes`, `pclmulqdq` and `ssse3` are
//! supported (see `hw/mod.rs`).

use core::arch::x86_64::*;
use core::fmt;

use crate::aead::AeadError;
use crate::util::{ct_eq, zeroize};

use super::super::{KEY_LEN, NONCE_LEN, TAG_LEN};
use super::x86_aesni::{
    ctr_bswap_mask, expand_key_ni, finalize_tag, ghash_poly, init_ctr, load16, mont_reduce,
    precompute_h_powers, store16,
};

/// Pre-expanded AVX2 + VAES + VPCLMULQDQ key state.
pub(crate) struct VaesKey {
    /// 15 AES-256 round keys, each broadcast to both 128-bit lanes (low lane is the 128-bit rk).
    rk256: [__m256i; 15],
    h_pow: [__m128i; 8],
    h_xor: [__m128i; 8],
    /// Pairs `(H_bar^{8-2i}, H_bar^{7-2i})` packed as `[lo128, hi128]` for 8-block VPCLMULQDQ.
    h_pow256: [__m256i; 4],
    /// Corresponding `lo^hi` Karatsuba masks for each pair in `h_pow256`.
    h_xor256: [__m256i; 4],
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
    let mut j0 = [0u8; 16];
    j0[..NONCE_LEN].copy_from_slice(nonce);
    j0[15] = 1;
    aes_encrypt_block_from_256(rk256, load16(&j0))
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

#[inline]
#[target_feature(enable = "avx2,vpclmulqdq,pclmulqdq")]
fn ghash_8blocks_vaes(
    y: __m128i,
    pairs: &[__m256i; 4],
    h_pow256: &[__m256i; 4],
    h_xor256: &[__m256i; 4],
    poly: __m128i,
) -> __m128i {
    let p0 = _mm256_xor_si256(pairs[0], _mm256_zextsi128_si256(y));
    let mut lo = _mm256_clmulepi64_epi128::<0x00>(p0, h_pow256[0]);
    let mut hi = _mm256_clmulepi64_epi128::<0x11>(p0, h_pow256[0]);
    let p0x = _mm256_xor_si256(p0, _mm256_shuffle_epi32::<0x4E>(p0));
    let mut mid = _mm256_clmulepi64_epi128::<0x00>(p0x, h_xor256[0]);

    for i in 1..4 {
        karatsuba_acc256(
            &mut lo,
            &mut mid,
            &mut hi,
            pairs[i],
            h_pow256[i],
            h_xor256[i],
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
    h_pow256: &[__m256i; 4],
    h_xor256: &[__m256i; 4],
) -> __m128i {
    let bswap256 = bswap_mask256();
    let poly = ghash_poly();

    let (chunks128, rem) = data.as_chunks::<128>();
    for chunk in chunks128 {
        let raw = chunk.as_chunks::<32>().0;
        let pairs = [
            _mm256_shuffle_epi8(load32(&raw[0]), bswap256),
            _mm256_shuffle_epi8(load32(&raw[1]), bswap256),
            _mm256_shuffle_epi8(load32(&raw[2]), bswap256),
            _mm256_shuffle_epi8(load32(&raw[3]), bswap256),
        ];
        y = ghash_8blocks_vaes(y, &pairs, h_pow256, h_xor256, poly);
    }

    if !rem.is_empty() {
        y = super::x86_aesni::ghash_absorb_slice(y, rem, h_pow, h_xor);
    }
    y
}

/// Encrypts 8 blocks (4 YMM registers) in parallel with VAES.
#[inline]
#[target_feature(enable = "avx2,vaes")]
fn vaes_ctr_8blocks(
    rk256: &[__m256i; 15],
    ctr256: &mut __m256i,
    ctr_bswap256: __m256i,
    two256: __m256i,
) -> [__m256i; 4] {
    let mut s = [_mm256_setzero_si256(); 4];
    let mut c = *ctr256;
    let r0 = rk256[0];
    for slot in &mut s {
        *slot = _mm256_xor_si256(_mm256_shuffle_epi8(c, ctr_bswap256), r0);
        c = _mm256_add_epi32(c, two256);
    }
    *ctr256 = c;

    for &k in &rk256[1..14] {
        for slot in &mut s {
            *slot = _mm256_aesenc_epi128(*slot, k);
        }
    }
    let last = rk256[14];
    for slot in &mut s {
        *slot = _mm256_aesenclast_epi128(*slot, last);
    }
    s
}

/// Stitched 8-block VAES + 8-block VPCLMULQDQ GHASH of the previous 4 YMM ciphertext pairs.
#[inline]
#[target_feature(enable = "avx2,vaes,vpclmulqdq,pclmulqdq")]
fn vaes_ctr_8_stitched_ghash(
    key: &VaesKey,
    ctr256: &mut __m256i,
    ctr_bswap256: __m256i,
    two256: __m256i,
    y: __m128i,
    prev: &[__m256i; 4],
    poly: __m128i,
) -> ([__m256i; 4], __m128i) {
    let rk256 = &key.rk256;
    let h_pow256 = &key.h_pow256;
    let h_xor256 = &key.h_xor256;
    let mut s = [_mm256_setzero_si256(); 4];
    let mut c = *ctr256;
    let r0 = rk256[0];
    for slot in &mut s {
        *slot = _mm256_xor_si256(_mm256_shuffle_epi8(c, ctr_bswap256), r0);
        c = _mm256_add_epi32(c, two256);
    }
    *ctr256 = c;

    // Rounds 1..=2 + pair 0.
    for slot in &mut s {
        *slot = _mm256_aesenc_epi128(*slot, rk256[1]);
    }
    let p0 = _mm256_xor_si256(prev[0], _mm256_zextsi128_si256(y));
    let mut lo = _mm256_clmulepi64_epi128::<0x00>(p0, h_pow256[0]);
    let mut hi = _mm256_clmulepi64_epi128::<0x11>(p0, h_pow256[0]);
    let p0x = _mm256_xor_si256(p0, _mm256_shuffle_epi32::<0x4E>(p0));
    let mut mid = _mm256_clmulepi64_epi128::<0x00>(p0x, h_xor256[0]);

    for slot in &mut s {
        *slot = _mm256_aesenc_epi128(*slot, rk256[2]);
    }
    karatsuba_acc256(
        &mut lo,
        &mut mid,
        &mut hi,
        prev[1],
        h_pow256[1],
        h_xor256[1],
    );

    for slot in &mut s {
        *slot = _mm256_aesenc_epi128(*slot, rk256[3]);
    }
    karatsuba_acc256(
        &mut lo,
        &mut mid,
        &mut hi,
        prev[2],
        h_pow256[2],
        h_xor256[2],
    );

    for slot in &mut s {
        *slot = _mm256_aesenc_epi128(*slot, rk256[4]);
    }
    karatsuba_acc256(
        &mut lo,
        &mut mid,
        &mut hi,
        prev[3],
        h_pow256[3],
        h_xor256[3],
    );

    // Round 5 + fold 256 -> 128 + Karatsuba combine.
    for slot in &mut s {
        *slot = _mm256_aesenc_epi128(*slot, rk256[5]);
    }
    let lo128 = fold256(lo);
    let hi128 = fold256(hi);
    let mid128 = _mm_xor_si128(fold256(mid), _mm_xor_si128(lo128, hi128));
    let lo128 = _mm_xor_si128(lo128, _mm_slli_si128::<8>(mid128));
    let hi128 = _mm_xor_si128(hi128, _mm_srli_si128::<8>(mid128));

    // Round 6 + Montgomery reduction step 1.
    for slot in &mut s {
        *slot = _mm256_aesenc_epi128(*slot, rk256[6]);
    }
    let a = _mm_clmulepi64_si128::<0x10>(lo128, poly);
    let lo2 = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo128), a);

    // Round 7 + Montgomery reduction step 2.
    for slot in &mut s {
        *slot = _mm256_aesenc_epi128(*slot, rk256[7]);
    }
    let b = _mm_clmulepi64_si128::<0x10>(lo2, poly);
    let y_next = _mm_xor_si128(_mm_xor_si128(hi128, _mm_shuffle_epi32::<0x4E>(lo2)), b);

    // Remaining rounds 8..=14.
    for &k in &rk256[8..14] {
        for slot in &mut s {
            *slot = _mm256_aesenc_epi128(*slot, k);
        }
    }
    let last = rk256[14];
    for slot in &mut s {
        *slot = _mm256_aesenclast_epi128(*slot, last);
    }
    (s, y_next)
}

/// [`ctr_xor_vaes`] from `src` into `dst` (same length).
#[target_feature(enable = "avx2,vaes,aes,ssse3")]
fn ctr_xor_vaes_into(rk256: &[__m256i; 15], nonce: &[u8; NONCE_LEN], src: &[u8], dst: &mut [u8]) {
    let ctr_bswap256 = ctr_bswap_mask256();
    let ctr_bswap = ctr_bswap_mask();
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

    let (d128, drem) = drem.as_chunks_mut::<128>();
    let (s128, srem) = srem.as_chunks::<128>();
    for (dchunk, schunk) in d128.iter_mut().zip(s128) {
        let ks = vaes_ctr_8blocks(rk256, &mut ctr256, ctr_bswap256, two256);
        let (dq, _) = dchunk.as_chunks_mut::<32>();
        let (sq, _) = schunk.as_chunks::<32>();
        for ((d, sb), &k) in dq.iter_mut().zip(sq).zip(ks.iter()) {
            store32(d, _mm256_xor_si256(load32(sb), k));
        }
    }

    let mut ctr = _mm256_castsi256_si128(ctr256);
    let (dfull, dtail) = drem.as_chunks_mut::<16>();
    let (sfull, stail) = srem.as_chunks::<16>();
    for (d, sb) in dfull.iter_mut().zip(sfull) {
        let blk = _mm_shuffle_epi8(ctr, ctr_bswap);
        ctr = _mm_add_epi32(ctr, one);
        let ks = aes_encrypt_block_from_256(rk256, blk);
        store16(d, _mm_xor_si128(load16(sb), ks));
    }
    if !dtail.is_empty() {
        let blk = _mm_shuffle_epi8(ctr, ctr_bswap);
        let ks = aes_encrypt_block_from_256(rk256, blk);
        let mut ks_bytes = [0u8; 16];
        store16(&mut ks_bytes, ks);
        for ((d, sb), k) in dtail.iter_mut().zip(stail).zip(ks_bytes.iter()) {
            *d = *sb ^ *k;
        }
        zeroize(&mut ks_bytes);
    }
}

/// Runs 16-block (8 YMM) + 8-block (4 YMM) VAES-CTR over `buf` starting at counter `2`.
#[target_feature(enable = "avx2,vaes,aes,ssse3")]
fn ctr_xor_vaes(rk256: &[__m256i; 15], nonce: &[u8; NONCE_LEN], buf: &mut [u8]) {
    let ctr_bswap256 = ctr_bswap_mask256();
    let ctr_bswap = ctr_bswap_mask();
    let one = _mm_set_epi32(1, 0, 0, 0);
    let two256 = _mm256_set_epi32(2, 0, 0, 0, 2, 0, 0, 0);

    let c0 = init_ctr(nonce, 2);
    let c1 = _mm_add_epi32(c0, one);
    let mut ctr256 = _mm256_set_m128i(c1, c0);

    // 16 blocks (256 bytes, 8 YMM registers) per iteration to saturate 2x256-bit VAES pipes.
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

    // Remaining 8-block (128 byte) chunk if present.
    let (chunks128, rem) = rem.as_chunks_mut::<128>();
    for chunk in chunks128 {
        let ks = vaes_ctr_8blocks(rk256, &mut ctr256, ctr_bswap256, two256);
        for (dst, &k) in chunk.as_chunks_mut::<32>().0.iter_mut().zip(ks.iter()) {
            store32(dst, _mm256_xor_si256(load32(dst), k));
        }
    }

    // Remaining < 128 bytes.
    let mut ctr = _mm256_castsi256_si128(ctr256);
    let (full, tail) = rem.as_chunks_mut::<16>();
    for dst in full {
        let blk = _mm_shuffle_epi8(ctr, ctr_bswap);
        ctr = _mm_add_epi32(ctr, one);
        let ks = aes_encrypt_block_from_256(rk256, blk);
        store16(dst, _mm_xor_si128(load16(dst), ks));
    }
    if !tail.is_empty() {
        let blk = _mm_shuffle_epi8(ctr, ctr_bswap);
        let ks = aes_encrypt_block_from_256(rk256, blk);
        let mut ks_bytes = [0u8; 16];
        store16(&mut ks_bytes, ks);
        for (d, s) in tail.iter_mut().zip(ks_bytes.iter()) {
            *d ^= *s;
        }
        zeroize(&mut ks_bytes);
    }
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
        for v in rk.iter_mut() {
            *v = _mm_setzero_si128();
        }
        core::hint::black_box(&mut rk);
        let h_pow256 = [
            _mm256_set_m128i(h_pow[6], h_pow[7]),
            _mm256_set_m128i(h_pow[4], h_pow[5]),
            _mm256_set_m128i(h_pow[2], h_pow[3]),
            _mm256_set_m128i(h_pow[0], h_pow[1]),
        ];
        let h_xor256 = [
            _mm256_set_m128i(h_xor[6], h_xor[7]),
            _mm256_set_m128i(h_xor[4], h_xor[5]),
            _mm256_set_m128i(h_xor[2], h_xor[3]),
            _mm256_set_m128i(h_xor[0], h_xor[1]),
        ];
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
        let bswap256 = bswap_mask256();
        let ctr_bswap256 = ctr_bswap_mask256();
        let ctr_bswap = ctr_bswap_mask();
        let poly = ghash_poly();
        let one = _mm_set_epi32(1, 0, 0, 0);
        let two256 = _mm256_set_epi32(2, 0, 0, 0, 2, 0, 0, 0);

        let e_j0 = tag_mask_from_256(&self.rk256, nonce);
        let mut y = ghash_absorb_slice_vaes(
            _mm_setzero_si128(),
            aad,
            &self.h_pow,
            &self.h_xor,
            &self.h_pow256,
            &self.h_xor256,
        );

        let c0 = init_ctr(nonce, 2);
        let c1 = _mm_add_epi32(c0, one);
        let mut ctr256 = _mm256_set_m128i(c1, c0);

        let ct_len = buf.len();
        let (chunks128, rem) = buf.as_chunks_mut::<128>();

        if let Some((first, rest)) = chunks128.split_first_mut() {
            let ks = vaes_ctr_8blocks(&self.rk256, &mut ctr256, ctr_bswap256, two256);
            let mut prev = [_mm256_setzero_si256(); 4];
            for ((dst, &k), p) in first
                .as_chunks_mut::<32>()
                .0
                .iter_mut()
                .zip(ks.iter())
                .zip(prev.iter_mut())
            {
                let ct = _mm256_xor_si256(load32(dst), k);
                store32(dst, ct);
                *p = _mm256_shuffle_epi8(ct, bswap256);
            }

            for chunk in rest {
                let (ks, y_next) = vaes_ctr_8_stitched_ghash(
                    self,
                    &mut ctr256,
                    ctr_bswap256,
                    two256,
                    y,
                    &prev,
                    poly,
                );
                y = y_next;
                for ((dst, &k), p) in chunk
                    .as_chunks_mut::<32>()
                    .0
                    .iter_mut()
                    .zip(ks.iter())
                    .zip(prev.iter_mut())
                {
                    let ct = _mm256_xor_si256(load32(dst), k);
                    store32(dst, ct);
                    *p = _mm256_shuffle_epi8(ct, bswap256);
                }
            }

            y = ghash_8blocks_vaes(y, &prev, &self.h_pow256, &self.h_xor256, poly);
        }

        // Remaining < 128 bytes.
        let mut ctr = _mm256_castsi256_si128(ctr256);
        let (full, tail) = rem.as_chunks_mut::<16>();
        for dst in full {
            let blk = _mm_shuffle_epi8(ctr, ctr_bswap);
            ctr = _mm_add_epi32(ctr, one);
            let ks = aes_encrypt_block_from_256(&self.rk256, blk);
            store16(dst, _mm_xor_si128(load16(dst), ks));
        }
        if !tail.is_empty() {
            let blk = _mm_shuffle_epi8(ctr, ctr_bswap);
            let ks = aes_encrypt_block_from_256(&self.rk256, blk);
            let mut ks_bytes = [0u8; 16];
            store16(&mut ks_bytes, ks);
            for (d, s) in tail.iter_mut().zip(ks_bytes.iter()) {
                *d ^= *s;
            }
            zeroize(&mut ks_bytes);
        }
        if !rem.is_empty() {
            y = super::x86_aesni::ghash_absorb_slice(y, rem, &self.h_pow, &self.h_xor);
        }

        finalize_tag(y, aad.len(), ct_len, self.h_pow[0], self.h_xor[0], e_j0)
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
        ctr_xor_vaes(&self.rk256, nonce, buf);
        Ok(())
    }
}
