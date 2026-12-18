//! 4-block ChaCha20 with NEON (baseline on aarch64; this module is only built when the target
//! enables it and is little-endian, so byte order matches the scalar code).

use core::arch::aarch64::*;

/// Quarter round on vectors `a`, `b`, `c`, `d` of `x` (four blocks at once). Rotations by 16
/// swap 16-bit halves (`rev32`); the others shift left and insert the shifted-out bits with
/// `sri` (shift right and insert).
#[inline]
#[target_feature(enable = "neon")]
fn qr(x: &mut [uint32x4_t; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = vaddq_u32(x[a], x[b]);
    let t = veorq_u32(x[d], x[a]);
    x[d] = vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(t)));
    x[c] = vaddq_u32(x[c], x[d]);
    let t = veorq_u32(x[b], x[c]);
    x[b] = vsriq_n_u32::<20>(vshlq_n_u32::<12>(t), t);
    x[a] = vaddq_u32(x[a], x[b]);
    let t = veorq_u32(x[d], x[a]);
    x[d] = vsriq_n_u32::<24>(vshlq_n_u32::<8>(t), t);
    x[c] = vaddq_u32(x[c], x[d]);
    let t = veorq_u32(x[b], x[c]);
    x[b] = vsriq_n_u32::<25>(vshlq_n_u32::<7>(t), t);
}

/// 4×4 transpose of 32-bit lanes: input vector `i` holds word `w+i` of blocks 0..4, output
/// vector `k` holds words `w..w+4` of block `k`.
#[inline]
#[target_feature(enable = "neon")]
fn transpose(x0: uint32x4_t, x1: uint32x4_t, x2: uint32x4_t, x3: uint32x4_t) -> [uint32x4_t; 4] {
    // t0 = [x0[0], x1[0], x0[2], x1[2]], t1 = [x0[1], x1[1], x0[3], x1[3]], same for t2/t3.
    let t0 = vreinterpretq_u64_u32(vtrn1q_u32(x0, x1));
    let t1 = vreinterpretq_u64_u32(vtrn2q_u32(x0, x1));
    let t2 = vreinterpretq_u64_u32(vtrn1q_u32(x2, x3));
    let t3 = vreinterpretq_u64_u32(vtrn2q_u32(x2, x3));
    // Pair up the 64-bit halves.
    [
        vreinterpretq_u32_u64(vtrn1q_u64(t0, t2)),
        vreinterpretq_u32_u64(vtrn1q_u64(t1, t3)),
        vreinterpretq_u32_u64(vtrn2q_u64(t0, t2)),
        vreinterpretq_u32_u64(vtrn2q_u64(t1, t3)),
    ]
}

/// XORs `ks` into 16 bytes.
#[inline]
#[target_feature(enable = "neon")]
fn xor16(out: &mut [u8; 16], ks: uint32x4_t) {
    let p = out.as_mut_ptr();
    // SAFETY: `p` points to 16 valid, writable bytes borrowed mutably from `out`; byte loads and
    // stores have no alignment requirement.
    unsafe { vst1q_u8(p, veorq_u8(vld1q_u8(p), vreinterpretq_u8_u32(ks))) };
}

/// XORs the keystream of `blocks.len()` blocks (a multiple of 4) into `blocks`, the first one at
/// counter `state[12]`. Lane counters wrap modulo 2^32 (callers discard or never reach those).
#[target_feature(enable = "neon")]
pub(super) fn xor_blocks(state: &[u32; 16], blocks: &mut [[u8; 64]]) {
    debug_assert!(blocks.len().is_multiple_of(4));
    let mut init = state.map(|w| vdupq_n_u32(w));
    let c = state[12];
    let mut ctr = vdupq_n_u32(c);
    ctr = vsetq_lane_u32::<1>(c.wrapping_add(1), ctr);
    ctr = vsetq_lane_u32::<2>(c.wrapping_add(2), ctr);
    ctr = vsetq_lane_u32::<3>(c.wrapping_add(3), ctr);
    init[12] = ctr;
    let four = vdupq_n_u32(4);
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
            *xi = vaddq_u32(*xi, *ii);
        }
        for q in 0..4 {
            let ks = transpose(x[4 * q], x[4 * q + 1], x[4 * q + 2], x[4 * q + 3]);
            for (block, k) in group.iter_mut().zip(ks) {
                xor16(&mut block.as_chunks_mut::<16>().0[q], k);
            }
        }
        init[12] = vaddq_u32(init[12], four);
    }
}
