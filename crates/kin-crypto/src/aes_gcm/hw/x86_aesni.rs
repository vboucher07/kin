//! x86_64 AES-256-GCM using AES-NI + PCLMULQDQ + SSSE3.
//!
//! Only called after confirming `aes`, `pclmulqdq` and `ssse3` are supported (see `hw/mod.rs`).
//!
//! # Design
//!
//! - **AES-256-CTR**: 8 blocks (128 bytes) in flight across 8 XMM registers, hiding the 4-cycle
//!   `aesenc` latency.
//! - **GHASH**: reflected-domain Montgomery multiplication (Gueron/Kounavis) with 8 precomputed
//!   powers `H_bar^1..H_bar^8`, Karatsuba accumulation over 8 blocks, and a single 2-`pclmulqdq`
//!   reduction per 8 blocks (3.25 `pclmulqdq` per 16-byte block).
//! - **`seal_in_place`**: stitches 8-block AES-CTR with 8-way GHASH of the previous 8 ciphertext
//!   blocks across the 14 AES rounds.
//! - **`open_in_place`**: verifies the tag over the ciphertext first (zeroing `buf` on failure),
//!   then runs 8-block pipelined AES-CTR decryption.

use core::arch::x86_64::*;
use core::fmt;

use crate::aead::AeadError;
use crate::util::{ct_eq, zeroize};

use super::super::{KEY_LEN, NONCE_LEN, OpenPacket, SealPacket, TAG_LEN};

/// Pre-expanded AES-NI + PCLMULQDQ key state (496 bytes).
pub(crate) struct AesNiKey {
    /// 15 AES-256 round keys.
    pub(super) rk: [__m128i; 15],
    /// Precomputed GHASH powers `H_bar^1 .. H_bar^8` in reflected Montgomery domain
    /// (`H_bar^k = (H^k)* * t mod P*(t)`).
    pub(super) h_pow: [__m128i; 8],
    /// Low-64 XOR High-64 of each `h_pow[k]` (in low 64 bits), for Karatsuba GHASH.
    pub(super) h_xor: [__m128i; 8],
}

impl fmt::Debug for AesNiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesNiKey").finish_non_exhaustive()
    }
}

impl Drop for AesNiKey {
    fn drop(&mut self) {
        // SAFETY: SSE2 is part of the x86_64 baseline; `_mm_setzero_si128` is always available.
        let z = unsafe { _mm_setzero_si128() };
        for v in self.rk.iter_mut() {
            *v = z;
        }
        for v in self.h_pow.iter_mut() {
            *v = z;
        }
        for v in self.h_xor.iter_mut() {
            *v = z;
        }
        core::hint::black_box(&mut self.rk);
        core::hint::black_box(&mut self.h_pow);
        core::hint::black_box(&mut self.h_xor);
    }
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn load16(src: &[u8; 16]) -> __m128i {
    // SAFETY: `src` is a valid 16-byte array; `_mm_loadu_si128` has no alignment requirement.
    unsafe { _mm_loadu_si128(src.as_ptr().cast::<__m128i>()) }
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn store16(dst: &mut [u8; 16], v: __m128i) {
    // SAFETY: `dst` is a valid mutable 16-byte array; `_mm_storeu_si128` has no alignment requirement.
    unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast::<__m128i>(), v) }
}

/// Byte-reversal mask for converting between GCM big-endian blocks and the reflected domain.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn bswap_mask() -> __m128i {
    _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0)
}

/// Mask that byte-swaps only the 32-bit counter in bytes 12..16 (keeping bytes 0..12 in place).
#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn ctr_bswap_mask() -> __m128i {
    _mm_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12)
}

/// Montgomery reduction polynomial high half: `P*(t) = t^128 + (0xC200_0000_0000_0000)*t^64 + 1`.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn ghash_poly() -> __m128i {
    _mm_set_epi64x(0xC200_0000_0000_0000u64 as i64, 1)
}

#[inline]
#[target_feature(enable = "aes")]
fn expand_even<const RCON: i32>(a: __m128i, b: __m128i) -> __m128i {
    let t = _mm_shuffle_epi32::<0xFF>(_mm_aeskeygenassist_si128::<RCON>(b));
    let mut r = _mm_xor_si128(a, _mm_slli_si128::<4>(a));
    r = _mm_xor_si128(r, _mm_slli_si128::<8>(r));
    _mm_xor_si128(r, t)
}

#[inline]
#[target_feature(enable = "aes")]
fn expand_odd(b: __m128i, a_new: __m128i) -> __m128i {
    let t = _mm_shuffle_epi32::<0xAA>(_mm_aeskeygenassist_si128::<0x00>(a_new));
    let mut r = _mm_xor_si128(b, _mm_slli_si128::<4>(b));
    r = _mm_xor_si128(r, _mm_slli_si128::<8>(r));
    _mm_xor_si128(r, t)
}

/// Expands a 256-bit key into 15 AES-NI round keys.
#[target_feature(enable = "aes")]
pub(super) fn expand_key_ni(key: &[u8; KEY_LEN]) -> [__m128i; 15] {
    let mut k0 = load16(key[0..16].try_into().unwrap());
    let mut k1 = load16(key[16..32].try_into().unwrap());
    let mut rk = [_mm_setzero_si128(); 15];
    rk[0] = k0;
    rk[1] = k1;
    k0 = expand_even::<0x01>(k0, k1);
    rk[2] = k0;
    k1 = expand_odd(k1, k0);
    rk[3] = k1;
    k0 = expand_even::<0x02>(k0, k1);
    rk[4] = k0;
    k1 = expand_odd(k1, k0);
    rk[5] = k1;
    k0 = expand_even::<0x04>(k0, k1);
    rk[6] = k0;
    k1 = expand_odd(k1, k0);
    rk[7] = k1;
    k0 = expand_even::<0x08>(k0, k1);
    rk[8] = k0;
    k1 = expand_odd(k1, k0);
    rk[9] = k1;
    k0 = expand_even::<0x10>(k0, k1);
    rk[10] = k0;
    k1 = expand_odd(k1, k0);
    rk[11] = k1;
    k0 = expand_even::<0x20>(k0, k1);
    rk[12] = k0;
    k1 = expand_odd(k1, k0);
    rk[13] = k1;
    k0 = expand_even::<0x40>(k0, k1);
    rk[14] = k0;
    rk
}

/// Encrypts a single block with AES-256.
#[inline]
#[target_feature(enable = "aes")]
pub(super) fn aes_encrypt_block(rk: &[__m128i; 15], mut s: __m128i) -> __m128i {
    s = _mm_xor_si128(s, rk[0]);
    for &k in &rk[1..14] {
        s = _mm_aesenc_si128(s, k);
    }
    _mm_aesenclast_si128(s, rk[14])
}

/// Computes `h * t mod P*(t)` in the reflected domain (constant-time).
#[inline]
#[target_feature(enable = "sse2")]
fn gf_mul_by_t(h: __m128i) -> __m128i {
    let carry_mid = _mm_slli_si128::<8>(_mm_srli_epi64::<63>(h));
    let shifted = _mm_or_si128(_mm_slli_epi64::<1>(h), carry_mid);
    let mask = _mm_shuffle_epi32::<0xFF>(_mm_srai_epi32::<31>(h));
    _mm_xor_si128(shifted, _mm_and_si128(mask, ghash_poly()))
}

/// Reduces a 256-bit reflected product `(lo, hi)` by `t^{-128} mod P*(t)` in 2 `pclmulqdq`s.
#[inline]
#[target_feature(enable = "pclmulqdq")]
pub(super) fn mont_reduce(lo: __m128i, hi: __m128i, poly: __m128i) -> __m128i {
    let a = _mm_clmulepi64_si128::<0x10>(lo, poly);
    let lo2 = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo), a);
    let b = _mm_clmulepi64_si128::<0x10>(lo2, poly);
    _mm_xor_si128(_mm_xor_si128(hi, _mm_shuffle_epi32::<0x4E>(lo2)), b)
}

/// Computes `a * b * t^{-128} mod P*(t)` in the reflected domain (Karatsuba + Montgomery).
#[inline]
#[target_feature(enable = "pclmulqdq")]
pub(super) fn ghash_mul_single(a: __m128i, b: __m128i, b_xor: __m128i, poly: __m128i) -> __m128i {
    let lo = _mm_clmulepi64_si128::<0x00>(a, b);
    let hi = _mm_clmulepi64_si128::<0x11>(a, b);
    let ax = _mm_xor_si128(a, _mm_shuffle_epi32::<0x4E>(a));
    let mid = _mm_xor_si128(
        _mm_clmulepi64_si128::<0x00>(ax, b_xor),
        _mm_xor_si128(lo, hi),
    );
    let lo = _mm_xor_si128(lo, _mm_slli_si128::<8>(mid));
    let hi = _mm_xor_si128(hi, _mm_srli_si128::<8>(mid));
    mont_reduce(lo, hi, poly)
}

/// Accumulates one Karatsuba block product into `(lo, mid, hi)`.
#[inline]
#[target_feature(enable = "pclmulqdq")]
fn karatsuba_acc(
    lo: &mut __m128i,
    mid: &mut __m128i,
    hi: &mut __m128i,
    x: __m128i,
    h: __m128i,
    h_xor: __m128i,
) {
    *lo = _mm_xor_si128(*lo, _mm_clmulepi64_si128::<0x00>(x, h));
    *hi = _mm_xor_si128(*hi, _mm_clmulepi64_si128::<0x11>(x, h));
    let xx = _mm_xor_si128(x, _mm_shuffle_epi32::<0x4E>(x));
    *mid = _mm_xor_si128(*mid, _mm_clmulepi64_si128::<0x00>(xx, h_xor));
}

/// Finishes Karatsuba combination and reduces `(lo, mid, hi)` into a single GHASH state.
#[inline]
#[target_feature(enable = "pclmulqdq")]
fn karatsuba_reduce(lo: __m128i, mid: __m128i, hi: __m128i, poly: __m128i) -> __m128i {
    let mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
    let lo = _mm_xor_si128(lo, _mm_slli_si128::<8>(mid));
    let hi = _mm_xor_si128(hi, _mm_srli_si128::<8>(mid));
    mont_reduce(lo, hi, poly)
}

/// Builds the 8 precomputed GHASH powers `h_pow` (`H_bar^1..H_bar^8`) and `h_xor`.
#[target_feature(enable = "aes,pclmulqdq,ssse3")]
pub(super) fn precompute_h_powers(rk: &[__m128i; 15]) -> ([__m128i; 8], [__m128i; 8]) {
    let bswap = bswap_mask();
    let poly = ghash_poly();
    let h_raw = aes_encrypt_block(rk, _mm_setzero_si128());
    let h1 = gf_mul_by_t(_mm_shuffle_epi8(h_raw, bswap));
    let h1_xor = _mm_xor_si128(h1, _mm_shuffle_epi32::<0x4E>(h1));

    let mut h_pow = [_mm_setzero_si128(); 8];
    let mut h_xor = [_mm_setzero_si128(); 8];
    h_pow[0] = h1;
    h_xor[0] = h1_xor;
    for i in 1..8 {
        let hi = ghash_mul_single(h_pow[i - 1], h1, h1_xor, poly);
        h_pow[i] = hi;
        h_xor[i] = _mm_xor_si128(hi, _mm_shuffle_epi32::<0x4E>(hi));
    }
    (h_pow, h_xor)
}

/// Absorbs `1..=8` already-byte-swapped blocks into `y` with a single aggregated reduction.
#[inline]
#[target_feature(enable = "pclmulqdq")]
fn ghash_absorb_n(
    y: __m128i,
    blocks: &[__m128i],
    h_pow: &[__m128i; 8],
    h_xor: &[__m128i; 8],
    poly: __m128i,
) -> __m128i {
    let n = blocks.len();
    debug_assert!((1..=8).contains(&n));
    let mut lo = _mm_setzero_si128();
    let mut mid = _mm_setzero_si128();
    let mut hi = _mm_setzero_si128();
    let b0 = _mm_xor_si128(blocks[0], y);
    karatsuba_acc(&mut lo, &mut mid, &mut hi, b0, h_pow[n - 1], h_xor[n - 1]);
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
    karatsuba_reduce(lo, mid, hi, poly)
}

/// Absorbs an arbitrary byte slice into GHASH state `y`, zero-padding the final partial block.
#[target_feature(enable = "pclmulqdq,ssse3")]
pub(super) fn ghash_absorb_slice(
    mut y: __m128i,
    data: &[u8],
    h_pow: &[__m128i; 8],
    h_xor: &[__m128i; 8],
) -> __m128i {
    let bswap = bswap_mask();
    let poly = ghash_poly();

    let (chunks128, rem) = data.as_chunks::<128>();
    for chunk in chunks128 {
        let raw = chunk.as_chunks::<16>().0;
        let mut lo = _mm_setzero_si128();
        let mut mid = _mm_setzero_si128();
        let mut hi = _mm_setzero_si128();

        let b0 = _mm_xor_si128(_mm_shuffle_epi8(load16(&raw[0]), bswap), y);
        karatsuba_acc(&mut lo, &mut mid, &mut hi, b0, h_pow[7], h_xor[7]);
        for i in 1..8 {
            let bi = _mm_shuffle_epi8(load16(&raw[i]), bswap);
            karatsuba_acc(&mut lo, &mut mid, &mut hi, bi, h_pow[7 - i], h_xor[7 - i]);
        }
        y = karatsuba_reduce(lo, mid, hi, poly);
    }

    let (full, tail) = rem.as_chunks::<16>();
    let mut buf = [_mm_setzero_si128(); 8];
    let mut n = 0;
    for b in full {
        buf[n] = _mm_shuffle_epi8(load16(b), bswap);
        n += 1;
    }
    if !tail.is_empty() {
        let mut last = [0u8; 16];
        last[..tail.len()].copy_from_slice(tail);
        buf[n] = _mm_shuffle_epi8(load16(&last), bswap);
        n += 1;
    }
    if n > 0 {
        y = ghash_absorb_n(y, &buf[..n], h_pow, h_xor, poly);
    }
    y
}

/// Initializes the little-endian-counter vector `[nonce[0..12], ctr_le]`.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) fn init_ctr(nonce: &[u8; NONCE_LEN], ctr: u32) -> __m128i {
    let mut b = [0u8; 16];
    b[..NONCE_LEN].copy_from_slice(nonce);
    b[NONCE_LEN..].copy_from_slice(&ctr.to_le_bytes());
    load16(&b)
}

/// Computes `E_K(J0)` where `J0 = nonce || be32(1)`.
#[inline]
#[target_feature(enable = "aes")]
pub(super) fn tag_mask(rk: &[__m128i; 15], nonce: &[u8; NONCE_LEN]) -> __m128i {
    let mut j0 = [0u8; 16];
    j0[..NONCE_LEN].copy_from_slice(nonce);
    j0[15] = 1;
    aes_encrypt_block(rk, load16(&j0))
}

/// Finalizes the 16-byte authentication tag from GHASH state `y`, lengths, and `E_K(J0)`.
#[inline]
#[target_feature(enable = "pclmulqdq,ssse3")]
pub(super) fn finalize_tag(
    y: __m128i,
    aad_len: usize,
    ct_len: usize,
    h1: __m128i,
    h1_xor: __m128i,
    e_j0: __m128i,
) -> [u8; TAG_LEN] {
    let bswap = bswap_mask();
    let poly = ghash_poly();
    // Length block in reflected domain is already `[ct_bits, aad_bits]` in little-endian u64s!
    let len_blk = _mm_set_epi64x((aad_len as u64 * 8) as i64, (ct_len as u64 * 8) as i64);
    let y = ghash_mul_single(_mm_xor_si128(y, len_blk), h1, h1_xor, poly);
    let tag_vec = _mm_xor_si128(_mm_shuffle_epi8(y, bswap), e_j0);
    let mut tag = [0u8; TAG_LEN];
    store16(&mut tag, tag_vec);
    tag
}

/// Encrypts 8 counter blocks in parallel using 8 XMM lanes.
#[inline]
#[target_feature(enable = "aes,ssse3")]
fn aes_ctr_8blocks(
    rk: &[__m128i; 15],
    ctr: &mut __m128i,
    ctr_bswap: __m128i,
    one: __m128i,
) -> [__m128i; 8] {
    let mut s = [_mm_setzero_si128(); 8];
    let mut c = *ctr;
    for slot in &mut s {
        *slot = _mm_xor_si128(_mm_shuffle_epi8(c, ctr_bswap), rk[0]);
        c = _mm_add_epi32(c, one);
    }
    *ctr = c;
    for &k in &rk[1..14] {
        for slot in &mut s {
            *slot = _mm_aesenc_si128(*slot, k);
        }
    }
    let last = rk[14];
    for slot in &mut s {
        *slot = _mm_aesenclast_si128(*slot, last);
    }
    s
}

/// Stitched 8-block AES-256-CTR + 8-way Karatsuba GHASH of the previous 8 ciphertext blocks.
#[inline]
#[target_feature(enable = "aes,pclmulqdq,ssse3")]
fn aes_ctr_8_stitched_ghash(
    key: &AesNiKey,
    ctr: &mut __m128i,
    ctr_bswap: __m128i,
    one: __m128i,
    y: __m128i,
    prev: &[__m128i; 8],
    poly: __m128i,
) -> ([__m128i; 8], __m128i) {
    let rk = &key.rk;
    let h_pow = &key.h_pow;
    let h_xor = &key.h_xor;
    let mut s = [_mm_setzero_si128(); 8];
    let mut c = *ctr;
    for slot in &mut s {
        *slot = _mm_xor_si128(_mm_shuffle_epi8(c, ctr_bswap), rk[0]);
        c = _mm_add_epi32(c, one);
    }
    *ctr = c;

    let mut lo = _mm_setzero_si128();
    let mut mid = _mm_setzero_si128();
    let mut hi = _mm_setzero_si128();

    // Round 1 + GHASH block 0 (XORed with y).
    for slot in &mut s {
        *slot = _mm_aesenc_si128(*slot, rk[1]);
    }
    karatsuba_acc(
        &mut lo,
        &mut mid,
        &mut hi,
        _mm_xor_si128(prev[0], y),
        h_pow[7],
        h_xor[7],
    );

    // Rounds 2..=8 + GHASH blocks 1..=7.
    for (idx, &kr) in rk[2..=8].iter().enumerate() {
        for slot in &mut s {
            *slot = _mm_aesenc_si128(*slot, kr);
        }
        let b_idx = idx + 1;
        karatsuba_acc(
            &mut lo,
            &mut mid,
            &mut hi,
            prev[b_idx],
            h_pow[7 - b_idx],
            h_xor[7 - b_idx],
        );
    }

    // Round 9 + Karatsuba combine.
    for slot in &mut s {
        *slot = _mm_aesenc_si128(*slot, rk[9]);
    }
    let mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
    let lo = _mm_xor_si128(lo, _mm_slli_si128::<8>(mid));
    let hi = _mm_xor_si128(hi, _mm_srli_si128::<8>(mid));

    // Round 10 + Montgomery reduction step 1.
    for slot in &mut s {
        *slot = _mm_aesenc_si128(*slot, rk[10]);
    }
    let a = _mm_clmulepi64_si128::<0x10>(lo, poly);
    let lo2 = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(lo), a);

    // Round 11 + Montgomery reduction step 2.
    for slot in &mut s {
        *slot = _mm_aesenc_si128(*slot, rk[11]);
    }
    let b = _mm_clmulepi64_si128::<0x10>(lo2, poly);
    let y_next = _mm_xor_si128(_mm_xor_si128(hi, _mm_shuffle_epi32::<0x4E>(lo2)), b);

    // Rounds 12, 13, 14.
    for &k in &rk[12..14] {
        for slot in &mut s {
            *slot = _mm_aesenc_si128(*slot, k);
        }
    }
    let last = rk[14];
    for slot in &mut s {
        *slot = _mm_aesenclast_si128(*slot, last);
    }
    (s, y_next)
}

/// Encrypts `1..=8` 128-bit blocks in parallel using XMM AES-NI lanes.
#[inline]
#[target_feature(enable = "aes")]
fn aes_encrypt_up_to_8(rk: &[__m128i; 15], blocks: &[__m128i; 8], n: usize) -> [__m128i; 8] {
    debug_assert!((1..=8).contains(&n));
    let mut s = *blocks;
    for slot in s.iter_mut().take(n) {
        *slot = _mm_xor_si128(*slot, rk[0]);
    }
    for &k in &rk[1..14] {
        for slot in s.iter_mut().take(n) {
            *slot = _mm_aesenc_si128(*slot, k);
        }
    }
    let last = rk[14];
    for slot in s.iter_mut().take(n) {
        *slot = _mm_aesenclast_si128(*slot, last);
    }
    s
}

/// Runs 8-block pipelined AES-256-CTR over `buf` starting at counter `2`.
#[target_feature(enable = "aes,ssse3")]
fn ctr_xor_ni(rk: &[__m128i; 15], nonce: &[u8; NONCE_LEN], buf: &mut [u8]) {
    let ctr_bswap = ctr_bswap_mask();
    let one = _mm_set_epi32(1, 0, 0, 0);
    let mut ctr = init_ctr(nonce, 2);

    let (chunks128, rem) = buf.as_chunks_mut::<128>();
    for chunk in chunks128 {
        let ks = aes_ctr_8blocks(rk, &mut ctr, ctr_bswap, one);
        for (dst, &k) in chunk.as_chunks_mut::<16>().0.iter_mut().zip(ks.iter()) {
            store16(dst, _mm_xor_si128(load16(dst), k));
        }
    }

    if !rem.is_empty() {
        let n_blks = rem.len().div_ceil(16);
        let mut blks = [_mm_setzero_si128(); 8];
        for b in blks.iter_mut().take(n_blks) {
            *b = _mm_shuffle_epi8(ctr, ctr_bswap);
            ctr = _mm_add_epi32(ctr, one);
        }
        let ks = aes_encrypt_up_to_8(rk, &blks, n_blks);
        let (full, tail) = rem.as_chunks_mut::<16>();
        for (dst, &k) in full.iter_mut().zip(ks.iter()) {
            store16(dst, _mm_xor_si128(load16(dst), k));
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
}

#[inline]
#[target_feature(enable = "sse2")]
fn j0_block_ni(nonce: &[u8; NONCE_LEN]) -> __m128i {
    let mut j0 = [0u8; 16];
    j0[..NONCE_LEN].copy_from_slice(nonce);
    j0[15] = 1;
    load16(&j0)
}

impl AesNiKey {
    #[target_feature(enable = "aes,pclmulqdq,ssse3")]
    pub(crate) fn new(key: &[u8; KEY_LEN]) -> Self {
        let rk = expand_key_ni(key);
        let (h_pow, h_xor) = precompute_h_powers(&rk);
        Self { rk, h_pow, h_xor }
    }

    #[inline]
    #[target_feature(enable = "aes,pclmulqdq,ssse3")]
    fn seal_one_with_ej0(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        e_j0: __m128i,
    ) -> [u8; TAG_LEN] {
        let bswap = bswap_mask();
        let ctr_bswap = ctr_bswap_mask();
        let poly = ghash_poly();
        let one = _mm_set_epi32(1, 0, 0, 0);

        let mut y = ghash_absorb_slice(_mm_setzero_si128(), aad, &self.h_pow, &self.h_xor);

        let mut ctr = init_ctr(nonce, 2);
        let ct_len = buf.len();
        let (chunks128, rem) = buf.as_chunks_mut::<128>();

        if let Some((first, rest)) = chunks128.split_first_mut() {
            let ks = aes_ctr_8blocks(&self.rk, &mut ctr, ctr_bswap, one);
            let mut prev = [_mm_setzero_si128(); 8];
            for ((dst, &k), p) in first
                .as_chunks_mut::<16>()
                .0
                .iter_mut()
                .zip(ks.iter())
                .zip(prev.iter_mut())
            {
                let ct = _mm_xor_si128(load16(dst), k);
                store16(dst, ct);
                *p = _mm_shuffle_epi8(ct, bswap);
            }

            for chunk in rest {
                let (ks, y_next) =
                    aes_ctr_8_stitched_ghash(self, &mut ctr, ctr_bswap, one, y, &prev, poly);
                y = y_next;
                for ((dst, &k), p) in chunk
                    .as_chunks_mut::<16>()
                    .0
                    .iter_mut()
                    .zip(ks.iter())
                    .zip(prev.iter_mut())
                {
                    let ct = _mm_xor_si128(load16(dst), k);
                    store16(dst, ct);
                    *p = _mm_shuffle_epi8(ct, bswap);
                }
            }

            y = ghash_absorb_n(y, &prev, &self.h_pow, &self.h_xor, poly);
        }

        // Remaining < 128 bytes: encrypt in parallel and absorb in one aggregated GHASH.
        if !rem.is_empty() {
            let n_blks = rem.len().div_ceil(16);
            let mut blks = [_mm_setzero_si128(); 8];
            for b in blks.iter_mut().take(n_blks) {
                *b = _mm_shuffle_epi8(ctr, ctr_bswap);
                ctr = _mm_add_epi32(ctr, one);
            }
            let ks = aes_encrypt_up_to_8(&self.rk, &blks, n_blks);
            let (full, tail) = rem.as_chunks_mut::<16>();
            let mut rem_ct = [_mm_setzero_si128(); 8];
            let mut n = 0;
            for (dst, &k) in full.iter_mut().zip(ks.iter()) {
                let ct = _mm_xor_si128(load16(dst), k);
                store16(dst, ct);
                rem_ct[n] = _mm_shuffle_epi8(ct, bswap);
                n += 1;
            }
            if !tail.is_empty() {
                let mut ks_bytes = [0u8; 16];
                store16(&mut ks_bytes, ks[n]);
                let mut padded = [0u8; 16];
                for (i, d) in tail.iter_mut().enumerate() {
                    *d ^= ks_bytes[i];
                    padded[i] = *d;
                }
                zeroize(&mut ks_bytes);
                rem_ct[n] = _mm_shuffle_epi8(load16(&padded), bswap);
                n += 1;
            }
            y = ghash_absorb_n(y, &rem_ct[..n], &self.h_pow, &self.h_xor, poly);
        }

        finalize_tag(y, aad.len(), ct_len, self.h_pow[0], self.h_xor[0], e_j0)
    }

    #[target_feature(enable = "aes,pclmulqdq,ssse3")]
    pub(crate) fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        let e_j0 = tag_mask(&self.rk, nonce);
        self.seal_one_with_ej0(nonce, aad, buf, e_j0)
    }

    #[target_feature(enable = "aes,pclmulqdq,ssse3")]
    pub(crate) fn seal_batch(&self, packets: &mut [SealPacket<'_>]) {
        for group in packets.chunks_mut(8) {
            let mut j0s = [_mm_setzero_si128(); 8];
            for (dst, pkt) in j0s.iter_mut().zip(group.iter()) {
                *dst = j0_block_ni(&pkt.nonce);
            }
            let e_j0s = aes_encrypt_up_to_8(&self.rk, &j0s, group.len());
            for (pkt, &e_j0) in group.iter_mut().zip(e_j0s.iter()) {
                pkt.tag = self.seal_one_with_ej0(&pkt.nonce, pkt.aad, pkt.buf, e_j0);
            }
        }
    }

    #[target_feature(enable = "aes,pclmulqdq,ssse3")]
    pub(crate) fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadError> {
        let e_j0 = tag_mask(&self.rk, nonce);
        let y = ghash_absorb_slice(_mm_setzero_si128(), aad, &self.h_pow, &self.h_xor);
        let y = ghash_absorb_slice(y, buf, &self.h_pow, &self.h_xor);
        let mut expected =
            finalize_tag(y, aad.len(), buf.len(), self.h_pow[0], self.h_xor[0], e_j0);
        let ok = ct_eq(&expected, tag);
        zeroize(&mut expected);
        if !ok {
            zeroize(buf);
            return Err(AeadError);
        }
        ctr_xor_ni(&self.rk, nonce, buf);
        Ok(())
    }

    #[target_feature(enable = "aes,pclmulqdq,ssse3")]
    pub(crate) fn open_batch(&self, packets: &mut [OpenPacket<'_>]) {
        let bswap = bswap_mask();
        let ctr_bswap = ctr_bswap_mask();
        let poly = ghash_poly();
        let one = _mm_set_epi32(1, 0, 0, 0);
        let mut e_j0s = [_mm_setzero_si128(); 8];
        let mut prev_ok: Option<usize> = None;

        for i in 0..packets.len() {
            if (i & 7) == 0 {
                let end = (i + 8).min(packets.len());
                let mut j0s = [_mm_setzero_si128(); 8];
                for (dst, pkt) in j0s.iter_mut().zip(&packets[i..end]) {
                    *dst = j0_block_ni(&pkt.nonce);
                }
                e_j0s = aes_encrypt_up_to_8(&self.rk, &j0s, end - i);
            }
            let e_j0 = e_j0s[i & 7];
            let y_aad = ghash_absorb_slice(
                _mm_setzero_si128(),
                packets[i].aad,
                &self.h_pow,
                &self.h_xor,
            );
            let y = if let Some(p_idx) = prev_ok.take() {
                let (left, right) = packets.split_at_mut(i);
                let prev = &mut left[p_idx];
                let cur = &right[0];
                let mut ctr = init_ctr(&prev.nonce, 2);
                let (prev_128, prev_rem) = prev.buf.as_chunks_mut::<128>();
                let (cur_128, cur_rem) = cur.buf.as_chunks::<128>();
                let paired = prev_128.len().min(cur_128.len());
                let mut cur_y = y_aad;
                for (p_chunk, c_chunk) in prev_128[..paired].iter_mut().zip(&cur_128[..paired]) {
                    let raw = c_chunk.as_chunks::<16>().0;
                    let mut blks = [_mm_setzero_si128(); 8];
                    for (dst, src) in blks.iter_mut().zip(raw) {
                        *dst = _mm_shuffle_epi8(load16(src), bswap);
                    }
                    let (ks, y_next) = aes_ctr_8_stitched_ghash(
                        self, &mut ctr, ctr_bswap, one, cur_y, &blks, poly,
                    );
                    cur_y = y_next;
                    for (dst, &k) in p_chunk.as_chunks_mut::<16>().0.iter_mut().zip(ks.iter()) {
                        store16(dst, _mm_xor_si128(load16(dst), k));
                    }
                }
                for p_chunk in &mut prev_128[paired..] {
                    let ks = aes_ctr_8blocks(&self.rk, &mut ctr, ctr_bswap, one);
                    for (dst, &k) in p_chunk.as_chunks_mut::<16>().0.iter_mut().zip(ks.iter()) {
                        store16(dst, _mm_xor_si128(load16(dst), k));
                    }
                }
                if !prev_rem.is_empty() {
                    let n_blks = prev_rem.len().div_ceil(16);
                    let mut blks = [_mm_setzero_si128(); 8];
                    for b in blks.iter_mut().take(n_blks) {
                        *b = _mm_shuffle_epi8(ctr, ctr_bswap);
                        ctr = _mm_add_epi32(ctr, one);
                    }
                    let ks = aes_encrypt_up_to_8(&self.rk, &blks, n_blks);
                    let (full, tail) = prev_rem.as_chunks_mut::<16>();
                    for (dst, &k) in full.iter_mut().zip(ks.iter()) {
                        store16(dst, _mm_xor_si128(load16(dst), k));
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
                for c_chunk in &cur_128[paired..] {
                    let raw = c_chunk.as_chunks::<16>().0;
                    let mut blks = [_mm_setzero_si128(); 8];
                    for (dst, src) in blks.iter_mut().zip(raw) {
                        *dst = _mm_shuffle_epi8(load16(src), bswap);
                    }
                    cur_y = ghash_absorb_n(cur_y, &blks, &self.h_pow, &self.h_xor, poly);
                }
                if !cur_rem.is_empty() {
                    cur_y = ghash_absorb_slice(cur_y, cur_rem, &self.h_pow, &self.h_xor);
                }
                cur_y
            } else {
                ghash_absorb_slice(y_aad, packets[i].buf, &self.h_pow, &self.h_xor)
            };
            let mut expected = finalize_tag(
                y,
                packets[i].aad.len(),
                packets[i].buf.len(),
                self.h_pow[0],
                self.h_xor[0],
                e_j0,
            );
            let ok = ct_eq(&expected, &packets[i].tag);
            zeroize(&mut expected);
            if !ok {
                zeroize(packets[i].buf);
                packets[i].ok = false;
            } else {
                packets[i].ok = true;
                prev_ok = Some(i);
            }
        }

        if let Some(p_idx) = prev_ok {
            let prev = &mut packets[p_idx];
            ctr_xor_ni(&self.rk, &prev.nonce, prev.buf);
        }
    }
}
