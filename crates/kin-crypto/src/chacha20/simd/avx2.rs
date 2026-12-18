//! 8-block ChaCha20 with AVX2. Only called after AVX2 support has been established (see
//! `has_avx2` in the parent module).

use core::arch::x86_64::*;

/// `x <<< L` per 32-bit lane (`R = 32 - L`), for rotations that are not whole bytes.
#[inline]
#[target_feature(enable = "avx2")]
fn rotl<const L: i32, const R: i32>(x: __m256i) -> __m256i {
    _mm256_or_si256(_mm256_slli_epi32::<L>(x), _mm256_srli_epi32::<R>(x))
}

/// Quarter round on vectors `a`, `b`, `c`, `d` of `x` (eight blocks at once). The byte-sized
/// rotations (16 and 8) are byte shuffles, given as `pshufb` masks.
#[inline]
#[target_feature(enable = "avx2")]
fn qr(x: &mut [__m256i; 16], r16: __m256i, r8: __m256i, a: usize, b: usize, c: usize, d: usize) {
    x[a] = _mm256_add_epi32(x[a], x[b]);
    x[d] = _mm256_shuffle_epi8(_mm256_xor_si256(x[d], x[a]), r16);
    x[c] = _mm256_add_epi32(x[c], x[d]);
    x[b] = rotl::<12, 20>(_mm256_xor_si256(x[b], x[c]));
    x[a] = _mm256_add_epi32(x[a], x[b]);
    x[d] = _mm256_shuffle_epi8(_mm256_xor_si256(x[d], x[a]), r8);
    x[c] = _mm256_add_epi32(x[c], x[d]);
    x[b] = rotl::<7, 25>(_mm256_xor_si256(x[b], x[c]));
}

/// 4×4 transpose of 32-bit lanes within each 128-bit half: input `i` holds word `w+i` of blocks
/// 0..8; output `k` holds words `w..w+4` of block `k` (low half) and block `k+4` (high half).
#[inline]
#[target_feature(enable = "avx2")]
fn transpose(x0: __m256i, x1: __m256i, x2: __m256i, x3: __m256i) -> [__m256i; 4] {
    let t0 = _mm256_unpacklo_epi32(x0, x1);
    let t1 = _mm256_unpacklo_epi32(x2, x3);
    let t2 = _mm256_unpackhi_epi32(x0, x1);
    let t3 = _mm256_unpackhi_epi32(x2, x3);
    [
        _mm256_unpacklo_epi64(t0, t1),
        _mm256_unpackhi_epi64(t0, t1),
        _mm256_unpacklo_epi64(t2, t3),
        _mm256_unpackhi_epi64(t2, t3),
    ]
}

/// XORs `ks` into 32 bytes.
#[inline]
#[target_feature(enable = "avx2")]
fn xor32(out: &mut [u8; 32], ks: __m256i) {
    let p = out.as_mut_ptr().cast::<__m256i>();
    // SAFETY: `p` points to 32 valid, writable bytes borrowed mutably from `out`; the `u`
    // variants have no alignment requirement, and AVX is implied by the enabled AVX2.
    unsafe { _mm256_storeu_si256(p, _mm256_xor_si256(_mm256_loadu_si256(p), ks)) };
}

/// XORs the keystream of `blocks.len()` blocks (a multiple of 8) into `blocks`, the first one at
/// counter `state[12]`. The caller guarantees the counters do not wrap.
#[target_feature(enable = "avx2")]
pub(super) fn xor_blocks(state: &[u32; 16], blocks: &mut [[u8; 64]]) {
    debug_assert!(blocks.len().is_multiple_of(8));
    // pshufb masks (per 128-bit lane, byte indices low to high) for <<< 16 and <<< 8.
    let r16 = _mm256_setr_epi8(
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, //
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
    );
    let r8 = _mm256_setr_epi8(
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, //
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
    );
    let mut init = state.map(|w| _mm256_set1_epi32(w as i32));
    init[12] = _mm256_add_epi32(init[12], _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7));
    for group in blocks.as_chunks_mut::<8>().0 {
        let mut x = init;
        for _ in 0..10 {
            qr(&mut x, r16, r8, 0, 4, 8, 12);
            qr(&mut x, r16, r8, 1, 5, 9, 13);
            qr(&mut x, r16, r8, 2, 6, 10, 14);
            qr(&mut x, r16, r8, 3, 7, 11, 15);
            qr(&mut x, r16, r8, 0, 5, 10, 15);
            qr(&mut x, r16, r8, 1, 6, 11, 12);
            qr(&mut x, r16, r8, 2, 7, 8, 13);
            qr(&mut x, r16, r8, 3, 4, 9, 14);
        }
        for (xi, ii) in x.iter_mut().zip(&init) {
            *xi = _mm256_add_epi32(*xi, *ii);
        }
        // Bytes 32h..32h+32 of each block come from words 8h..8h+8.
        for h in 0..2 {
            let lo = transpose(x[8 * h], x[8 * h + 1], x[8 * h + 2], x[8 * h + 3]);
            let hi = transpose(x[8 * h + 4], x[8 * h + 5], x[8 * h + 6], x[8 * h + 7]);
            for k in 0..4 {
                // Block k: low halves of lo[k] (words 8h..8h+4) and hi[k] (8h+4..8h+8);
                // block k+4: the high halves.
                let bk = _mm256_permute2x128_si256::<0x20>(lo[k], hi[k]);
                let bk4 = _mm256_permute2x128_si256::<0x31>(lo[k], hi[k]);
                xor32(&mut group[k].as_chunks_mut::<32>().0[h], bk);
                xor32(&mut group[k + 4].as_chunks_mut::<32>().0[h], bk4);
            }
        }
        init[12] = _mm256_add_epi32(init[12], _mm256_set1_epi32(8));
    }
}
