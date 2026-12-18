//! 4-block ChaCha20 with SSE2 (baseline on every x86_64 CPU, so no detection is needed).

use core::arch::x86_64::*;

/// `x <<< L` per 32-bit lane (`R = 32 - L`). SSE2 has no rotate; shift both ways and OR.
#[inline]
#[target_feature(enable = "sse2")]
fn rotl<const L: i32, const R: i32>(x: __m128i) -> __m128i {
    _mm_or_si128(_mm_slli_epi32::<L>(x), _mm_srli_epi32::<R>(x))
}

/// `x <<< 16` per 32-bit lane: swap the 16-bit halves with two word shuffles.
#[inline]
#[target_feature(enable = "sse2")]
fn rotl16(x: __m128i) -> __m128i {
    _mm_shufflehi_epi16::<0xb1>(_mm_shufflelo_epi16::<0xb1>(x))
}

/// Quarter round on vectors `a`, `b`, `c`, `d` of `x` (four blocks at once).
#[inline]
#[target_feature(enable = "sse2")]
fn qr(x: &mut [__m128i; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = _mm_add_epi32(x[a], x[b]);
    x[d] = rotl16(_mm_xor_si128(x[d], x[a]));
    x[c] = _mm_add_epi32(x[c], x[d]);
    x[b] = rotl::<12, 20>(_mm_xor_si128(x[b], x[c]));
    x[a] = _mm_add_epi32(x[a], x[b]);
    x[d] = rotl::<8, 24>(_mm_xor_si128(x[d], x[a]));
    x[c] = _mm_add_epi32(x[c], x[d]);
    x[b] = rotl::<7, 25>(_mm_xor_si128(x[b], x[c]));
}

/// 4×4 transpose of 32-bit lanes: input vector `i` holds word `w+i` of blocks 0..4, output
/// vector `k` holds words `w..w+4` of block `k`.
#[inline]
#[target_feature(enable = "sse2")]
fn transpose(x0: __m128i, x1: __m128i, x2: __m128i, x3: __m128i) -> [__m128i; 4] {
    let t0 = _mm_unpacklo_epi32(x0, x1);
    let t1 = _mm_unpacklo_epi32(x2, x3);
    let t2 = _mm_unpackhi_epi32(x0, x1);
    let t3 = _mm_unpackhi_epi32(x2, x3);
    [
        _mm_unpacklo_epi64(t0, t1),
        _mm_unpackhi_epi64(t0, t1),
        _mm_unpacklo_epi64(t2, t3),
        _mm_unpackhi_epi64(t2, t3),
    ]
}

/// XORs `out[i] ^= ks` into 16 bytes.
#[inline]
#[target_feature(enable = "sse2")]
fn xor16(out: &mut [u8; 16], ks: __m128i) {
    let p = out.as_mut_ptr().cast::<__m128i>();
    // SAFETY: `p` points to 16 valid, writable bytes borrowed mutably from `out`; the `u`
    // variants have no alignment requirement.
    unsafe { _mm_storeu_si128(p, _mm_xor_si128(_mm_loadu_si128(p), ks)) };
}

/// XORs the keystream of `blocks.len()` blocks (a multiple of 4) into `blocks`, the first one at
/// counter `state[12] + offset`. The caller guarantees the counters do not wrap.
#[target_feature(enable = "sse2")]
pub(super) fn xor_blocks(state: &[u32; 16], offset: u32, blocks: &mut [[u8; 64]]) {
    debug_assert!(blocks.len().is_multiple_of(4));
    let mut init = state.map(|w| _mm_set1_epi32(w as i32));
    init[12] = _mm_add_epi32(
        _mm_set1_epi32(state[12].wrapping_add(offset) as i32),
        _mm_set_epi32(3, 2, 1, 0),
    );
    for group in blocks.as_chunks_mut::<4>().0 {
        let mut x = init;
        for _ in 0..10 {
            qr(&mut x, 0, 4, 8, 12);
            qr(&mut x, 1, 5, 9, 13);
            qr(&mut x, 2, 6, 10, 14);
            qr(&mut x, 3, 7, 11, 15);
            qr(&mut x, 0, 5, 10, 15);
            qr(&mut x, 1, 6, 11, 12);
            qr(&mut x, 2, 7, 8, 13);
            qr(&mut x, 3, 4, 9, 14);
        }
        for (xi, ii) in x.iter_mut().zip(&init) {
            *xi = _mm_add_epi32(*xi, *ii);
        }
        for q in 0..4 {
            let ks = transpose(x[4 * q], x[4 * q + 1], x[4 * q + 2], x[4 * q + 3]);
            for (block, k) in group.iter_mut().zip(ks) {
                xor16(&mut block.as_chunks_mut::<16>().0[q], k);
            }
        }
        init[12] = _mm_add_epi32(init[12], _mm_set1_epi32(4));
    }
}
