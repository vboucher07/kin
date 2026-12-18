//! Portable, constant-time AES-256-GCM (bitsliced AES + table-free GHASH).
//!
//! # AES-256 (bitsliced, 4 blocks at a time)
//!
//! Following BearSSL's `ct64` layout, four 16-byte AES blocks are transposed into eight `u64`
//! bitplanes `q[0..8]`, where `q[b]` holds bit `b` of all 64 bytes (`q[0]` = LSB, `q[7]` = MSB).
//! Within each `u64`:
//!
//! - bits `0..16`  hold AES row 0 (columns 0..4, 4 bits per cell: bit `k` is block `k`);
//! - bits `16..32` hold AES row 1;
//! - bits `32..48` hold AES row 2;
//! - bits `48..64` hold AES row 3.
//!
//! SubBytes uses the Boyar–Peralta (2010) 115-gate boolean circuit on `q[0..8]` (no S-box tables),
//! ShiftRows is four fixed shifts/masks per bitplane, and MixColumns is two fixed rotations plus
//! XORs per bitplane.
//!
//! # GHASH (carryless multiply via bit-spaced integer multiplies)
//!
//! Following BearSSL's `ghash_ctmul` technique, GF(2^128) multiplication is performed with
//! bit-spaced integer multiplications (4-bit spacing guarantees carries never cross into adjacent
//! spaced lanes) and two-level Karatsuba:
//!
//! - On 64-bit targets, 32×32→64 carryless multiplication uses 16 `u64` multiplies.
//! - On 32-bit targets (including `thumbv6m-none-eabi`, Cortex-M0+), 32×32→64 uses Karatsuba over
//!   16×16→32 (`u32 * u32 -> u32`, native `MULS` on M0+), avoiding 32×32→64 multiplies completely.
//!
//! No tables, no secret-dependent branches, no secret-dependent memory accesses, and no `unsafe`.

use core::fmt;

use crate::aead::AeadError;
use crate::util::{ct_eq, zeroize};

use super::{KEY_LEN, NONCE_LEN, TAG_LEN};

/// Number of AES-256 rounds.
const ROUNDS: usize = 14;

/// Round constants `Rcon[1..=7]` for AES-256 key expansion (only 7 are needed for 15 round keys).
const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

/// Pre-expanded portable AES-256-GCM key: bitsliced round keys and GHASH subkey `H = AES_K(0)`.
pub(crate) struct PortableKey {
    /// Round keys 0..=14, each bitsliced and broadcast across all 4 block lanes.
    sk: [[u64; 8]; ROUNDS + 1],
    /// GHASH subkey `H = AES_K(0^128)` in bit-reversed polynomial order:
    /// `h_lo` holds coefficients of `t^0..t^63`, `h_hi` holds `t^64..t^127`.
    h_lo: u64,
    h_hi: u64,
}

impl fmt::Debug for PortableKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortableKey").finish_non_exhaustive()
    }
}

impl Drop for PortableKey {
    fn drop(&mut self) {
        for rk in self.sk.iter_mut() {
            for w in rk.iter_mut() {
                *w = 0;
            }
        }
        self.h_lo = 0;
        self.h_hi = 0;
        core::hint::black_box(&mut self.sk);
        core::hint::black_box(&mut self.h_lo);
        core::hint::black_box(&mut self.h_hi);
    }
}

// ============================================================================
// Bitsliced AES-256
// ============================================================================

/// Boyar–Peralta (2010) 115-gate AES S-box applied in parallel to all 64 bytes in `q[0..8]`.
/// `q[0]` is LSB (`x7`), `q[7]` is MSB (`x0`).
#[inline]
fn sbox(q: &mut [u64; 8]) {
    let (x7, x6, x5, x4, x3, x2, x1, x0) = (q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]);

    // Top linear transform.
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // Middle non-linear layer (inversion in GF(2^4)).
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // Bottom linear transform (with NOT for the 0x63 constant bits).
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;

    let s0 = t59 ^ t63;
    let s6 = !(t56 ^ t62);
    let s7 = !(t48 ^ t60);
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = !(t64 ^ s3);
    let s2 = !(t55 ^ t67);

    q[0] = s7;
    q[1] = s6;
    q[2] = s5;
    q[3] = s4;
    q[4] = s3;
    q[5] = s2;
    q[6] = s1;
    q[7] = s0;
}

/// Evaluates the AES S-box on 4 bytes in a `u32` (for key expansion) using the bitsliced S-box.
#[inline]
fn sub_word(w: u32) -> u32 {
    let b = w.to_le_bytes();
    let mut q = [0u64; 8];
    for (i, &byte) in b.iter().enumerate() {
        for (bit, plane) in q.iter_mut().enumerate() {
            *plane |= u64::from((byte >> bit) & 1) << i;
        }
    }
    sbox(&mut q);
    let mut out = [0u8; 4];
    for (i, o) in out.iter_mut().enumerate() {
        let mut byte = 0u8;
        for (bit, &plane) in q.iter().enumerate() {
            byte |= (((plane >> i) & 1) as u8) << bit;
        }
        *o = byte;
    }
    u32::from_le_bytes(out)
}

/// ShiftRows on the bitsliced state `q[0..8]`.
#[inline]
fn shift_rows(q: &mut [u64; 8]) {
    for x in q.iter_mut() {
        let v = *x;
        *x = (v & 0x0000_0000_0000_FFFF)
            | ((v & 0x0000_0000_FFF0_0000) >> 4)
            | ((v & 0x0000_0000_000F_0000) << 12)
            | ((v & 0x0000_FF00_0000_0000) >> 8)
            | ((v & 0x0000_00FF_0000_0000) << 8)
            | ((v & 0xF000_0000_0000_0000) >> 12)
            | ((v & 0x0FFF_0000_0000_0000) << 4);
    }
}

/// MixColumns on the bitsliced state `q[0..8]`.
#[inline]
fn mix_columns(q: &mut [u64; 8]) {
    let mut r1 = [0u64; 8];
    let mut t = [0u64; 8];
    let mut u = [0u64; 8];
    for i in 0..8 {
        r1[i] = q[i].rotate_right(16);
        t[i] = q[i] ^ r1[i];
        u[i] = r1[i] ^ t[i].rotate_right(32);
    }
    q[0] = t[7] ^ u[0];
    q[1] = t[0] ^ t[7] ^ u[1];
    q[2] = t[1] ^ u[2];
    q[3] = t[2] ^ t[7] ^ u[3];
    q[4] = t[3] ^ t[7] ^ u[4];
    q[5] = t[4] ^ u[5];
    q[6] = t[5] ^ u[6];
    q[7] = t[6] ^ u[7];
}

/// Delta swap between two `u64` words.
#[inline(always)]
fn swap_pair(a: &mut u64, b: &mut u64, shift: u32, mask: u64) {
    let t = ((*a >> shift) ^ *b) & mask;
    *b ^= t;
    *a ^= t << shift;
}

/// Delta swap inside a single `u64` word.
#[inline(always)]
fn swap_self(x: u64, shift: u32, mask: u64) -> u64 {
    let t = ((x >> shift) ^ x) & mask;
    x ^ t ^ (t << shift)
}

/// Packs 4 AES blocks into the bitsliced `[u64; 8]` representation.
#[inline]
fn pack_blocks(blocks: &[[u8; 16]; 4]) -> [u64; 8] {
    let mut q = [0u64; 8];
    for k in 0..4 {
        let b = &blocks[k];
        // Rows 0 and 1 in row-major order.
        q[k] = u64::from_le_bytes([b[0], b[4], b[8], b[12], b[1], b[5], b[9], b[13]]);
        // Rows 2 and 3 in row-major order.
        q[4 + k] = u64::from_le_bytes([b[2], b[6], b[10], b[14], b[3], b[7], b[11], b[15]]);
    }

    // Stage 1: interleave bits across pairs of blocks (0,1), (2,3), (4,5), (6,7).
    for i in (0..8).step_by(2) {
        let (left, right) = q.split_at_mut(i + 1);
        swap_pair(&mut left[i], &mut right[0], 1, 0x5555_5555_5555_5555);
    }
    // Stage 2: interleave 2-bit groups across (0,2), (1,3), (4,6), (5,7).
    for base in [0usize, 4] {
        for off in 0..2 {
            let (left, right) = q.split_at_mut(base + off + 2);
            swap_pair(
                &mut left[base + off],
                &mut right[0],
                2,
                0x3333_3333_3333_3333,
            );
        }
    }
    // Compact even nibbles (bitplane b) to low 32 bits and odd nibbles (bitplane b+4) to high 32.
    for x in q.iter_mut() {
        let mut v = *x;
        v = swap_self(v, 4, 0x00F0_00F0_00F0_00F0);
        v = swap_self(v, 8, 0x0000_FF00_0000_FF00);
        v = swap_self(v, 16, 0x0000_0000_FFFF_0000);
        *x = v;
    }
    // Stage 3: combine rows 0..1 (low 32) and rows 2..3 (high 32) across (0,4)..(3,7).
    for i in 0..4 {
        let (left, right) = q.split_at_mut(i + 4);
        swap_pair(&mut left[i], &mut right[0], 32, 0x0000_0000_FFFF_FFFF);
    }
    q
}

/// Unpacks the bitsliced `[u64; 8]` representation back into 4 AES blocks.
#[inline]
fn unpack_blocks(mut q: [u64; 8]) -> [[u8; 16]; 4] {
    // Exact reverse of `pack_blocks`.
    for i in 0..4 {
        let (left, right) = q.split_at_mut(i + 4);
        swap_pair(&mut left[i], &mut right[0], 32, 0x0000_0000_FFFF_FFFF);
    }
    for x in q.iter_mut() {
        let mut v = *x;
        v = swap_self(v, 16, 0x0000_0000_FFFF_0000);
        v = swap_self(v, 8, 0x0000_FF00_0000_FF00);
        v = swap_self(v, 4, 0x00F0_00F0_00F0_00F0);
        *x = v;
    }
    for base in [0usize, 4] {
        for off in 0..2 {
            let (left, right) = q.split_at_mut(base + off + 2);
            swap_pair(
                &mut left[base + off],
                &mut right[0],
                2,
                0x3333_3333_3333_3333,
            );
        }
    }
    for i in (0..8).step_by(2) {
        let (left, right) = q.split_at_mut(i + 1);
        swap_pair(&mut left[i], &mut right[0], 1, 0x5555_5555_5555_5555);
    }

    let mut out = [[0u8; 16]; 4];
    for k in 0..4 {
        let r01 = q[k].to_le_bytes();
        let r23 = q[4 + k].to_le_bytes();
        out[k] = [
            r01[0], r01[4], r23[0], r23[4], r01[1], r01[5], r23[1], r23[5], r01[2], r01[6], r23[2],
            r23[6], r01[3], r01[7], r23[3], r23[7],
        ];
    }
    out
}

/// Expands a 256-bit AES key into 15 bitsliced round keys (broadcast to all 4 lanes).
fn expand_key(key: &[u8; KEY_LEN]) -> [[u64; 8]; ROUNDS + 1] {
    let mut w = [0u32; 60];
    for (word, chunk) in w[..8].iter_mut().zip(key.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*chunk);
    }
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            // RotWord on little-endian bytes [b0,b1,b2,b3] -> [b1,b2,b3,b0] is rotate_right(8).
            temp = sub_word(temp.rotate_right(8)) ^ u32::from(RCON[i / 8 - 1]);
        } else if i % 8 == 4 {
            temp = sub_word(temp);
        }
        w[i] = w[i - 8] ^ temp;
    }

    let mut sk = [[0u64; 8]; ROUNDS + 1];
    for (r, rk) in sk.iter_mut().enumerate() {
        let mut block = [0u8; 16];
        for c in 0..4 {
            block[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c].to_le_bytes());
        }
        *rk = pack_blocks(&[block, block, block, block]);
        zeroize(&mut block);
    }
    for word in w.iter_mut() {
        *word = 0;
    }
    core::hint::black_box(&mut w);
    sk
}

/// Encrypts 4 blocks in parallel with AES-256.
#[inline]
fn encrypt_4blocks(sk: &[[u64; 8]; ROUNDS + 1], blocks: &[[u8; 16]; 4]) -> [[u8; 16]; 4] {
    let mut q = pack_blocks(blocks);
    for i in 0..8 {
        q[i] ^= sk[0][i];
    }
    for rk in &sk[1..ROUNDS] {
        sbox(&mut q);
        shift_rows(&mut q);
        mix_columns(&mut q);
        for i in 0..8 {
            q[i] ^= rk[i];
        }
    }
    sbox(&mut q);
    shift_rows(&mut q);
    for i in 0..8 {
        q[i] ^= sk[ROUNDS][i];
    }
    unpack_blocks(q)
}

/// Encrypts a single AES-256 block.
#[inline]
fn encrypt_block(sk: &[[u64; 8]; ROUNDS + 1], block: &[u8; 16]) -> [u8; 16] {
    encrypt_4blocks(sk, &[*block, [0; 16], [0; 16], [0; 16]])[0]
}

// ============================================================================
// Constant-time GHASH (BearSSL ctmul-style, zero tables)
// ============================================================================

/// Carryless 16×16 → 32-bit multiplication using only 32-bit integer multiplies (Cortex-M0+ safe).
#[cfg(not(target_pointer_width = "64"))]
#[inline(always)]
fn bmul16(x: u16, y: u16) -> u32 {
    let x0 = u32::from(x & 0x1111);
    let x1 = u32::from(x & 0x2222);
    let x2 = u32::from(x & 0x4444);
    let x3 = u32::from(x & 0x8888);
    let y0 = u32::from(y & 0x1111);
    let y1 = u32::from(y & 0x2222);
    let y2 = u32::from(y & 0x4444);
    let y3 = u32::from(y & 0x8888);

    let z0 =
        (x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1))
            & 0x1111_1111;
    let z1 =
        (x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2))
            & 0x2222_2222;
    let z2 =
        (x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3))
            & 0x4444_4444;
    let z3 =
        (x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0))
            & 0x8888_8888;
    z0 | z1 | z2 | z3
}

/// Carryless 32×32 → 64-bit multiplication via 4-bit-spaced `u64` multiplies (64-bit targets).
#[cfg(target_pointer_width = "64")]
#[inline(always)]
fn bmul32(x: u32, y: u32) -> u64 {
    let x0 = u64::from(x & 0x1111_1111);
    let x1 = u64::from(x & 0x2222_2222);
    let x2 = u64::from(x & 0x4444_4444);
    let x3 = u64::from(x & 0x8888_8888);
    let y0 = u64::from(y & 0x1111_1111);
    let y1 = u64::from(y & 0x2222_2222);
    let y2 = u64::from(y & 0x4444_4444);
    let y3 = u64::from(y & 0x8888_8888);

    let z0 =
        (x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1))
            & 0x1111_1111_1111_1111;
    let z1 =
        (x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2))
            & 0x2222_2222_2222_2222;
    let z2 =
        (x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3))
            & 0x4444_4444_4444_4444;
    let z3 =
        (x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0))
            & 0x8888_8888_8888_8888;
    z0 | z1 | z2 | z3
}

/// Carryless 32×32 → 64-bit multiplication via Karatsuba over `bmul16` (32-bit targets, no 64-bit mul).
#[cfg(not(target_pointer_width = "64"))]
#[inline(always)]
fn bmul32(x: u32, y: u32) -> u64 {
    let x0 = x as u16;
    let x1 = (x >> 16) as u16;
    let y0 = y as u16;
    let y1 = (y >> 16) as u16;
    let z0 = u64::from(bmul16(x0, y0));
    let z2 = u64::from(bmul16(x1, y1));
    let z1 = u64::from(bmul16(x0 ^ x1, y0 ^ y1)) ^ z0 ^ z2;
    z0 ^ (z1 << 16) ^ (z2 << 32)
}

/// Carryless 64×64 → 128-bit multiplication via Karatsuba over `bmul32`.
/// Returns `(lo, hi)` where result = `lo + hi * 2^64`.
#[inline(always)]
fn bmul64(x: u64, y: u64) -> (u64, u64) {
    let x0 = x as u32;
    let x1 = (x >> 32) as u32;
    let y0 = y as u32;
    let y1 = (y >> 32) as u32;
    let z0 = bmul32(x0, y0);
    let z2 = bmul32(x1, y1);
    let z1 = bmul32(x0 ^ x1, y0 ^ y1) ^ z0 ^ z2;
    let lo = z0 ^ (z1 << 32);
    let hi = z2 ^ (z1 >> 32);
    (lo, hi)
}

/// Multiplies two elements of GF(2^128) represented in bit-reversed polynomial order
/// (`lo` = coefficients `t^0..t^63`, `hi` = coefficients `t^64..t^127`), reducing modulo
/// `t^128 + t^7 + t^2 + t + 1`.
#[inline]
fn ghash_mul(x_lo: u64, x_hi: u64, h_lo: u64, h_hi: u64) -> (u64, u64) {
    let (z0_lo, z0_hi) = bmul64(x_lo, h_lo);
    let (z2_lo, z2_hi) = bmul64(x_hi, h_hi);
    let (zm_lo, zm_hi) = bmul64(x_lo ^ x_hi, h_lo ^ h_hi);

    let mid_lo = zm_lo ^ z0_lo ^ z2_lo;
    let mid_hi = zm_hi ^ z0_hi ^ z2_hi;

    // 256-bit product as four 64-bit limbs: (p0, p1) = low 128 bits, (p2, p3) = high 128 bits.
    let p0 = z0_lo;
    let p1 = z0_hi ^ mid_lo;
    let p2 = z2_lo ^ mid_hi;
    let p3 = z2_hi;

    // Reduce (p2, p3) * t^128 modulo t^128 + t^7 + t^2 + t + 1.
    // Let hi = p2 + p3 * 2^64.
    // overflow = (hi >> 121) ^ (hi >> 126) ^ (hi >> 127) lives entirely in bits 0..7 of p2.
    let overflow = (p3 >> 57) ^ (p3 >> 62) ^ (p3 >> 63);
    let v_lo = p2 ^ overflow;
    let v_hi = p3;

    // r = v ^ (v << 1) ^ (v << 2) ^ (v << 7) (truncated to 128 bits).
    let r_lo = v_lo ^ (v_lo << 1) ^ (v_lo << 2) ^ (v_lo << 7);
    let r_hi =
        v_hi ^ (v_hi << 1) ^ (v_lo >> 63) ^ (v_hi << 2) ^ (v_lo >> 62) ^ (v_hi << 7) ^ (v_lo >> 57);

    (p0 ^ r_lo, p1 ^ r_hi)
}

/// Converts a 16-byte GCM block to bit-reversed polynomial order `(lo, hi)`.
#[inline(always)]
fn block_to_poly(b: &[u8; 16]) -> (u64, u64) {
    let lo = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]).reverse_bits();
    let hi =
        u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]).reverse_bits();
    (lo, hi)
}

/// Converts a bit-reversed polynomial `(lo, hi)` back to a 16-byte GCM block.
#[inline(always)]
fn poly_to_block(lo: u64, hi: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&lo.reverse_bits().to_be_bytes());
    out[8..].copy_from_slice(&hi.reverse_bits().to_be_bytes());
    out
}

/// Streaming portable GHASH state.
struct PortableGhash {
    h_lo: u64,
    h_hi: u64,
    y_lo: u64,
    y_hi: u64,
}

impl PortableGhash {
    #[inline]
    fn new(h_lo: u64, h_hi: u64) -> Self {
        Self {
            h_lo,
            h_hi,
            y_lo: 0,
            y_hi: 0,
        }
    }

    #[inline]
    fn absorb_block(&mut self, block: &[u8; 16]) {
        let (x_lo, x_hi) = block_to_poly(block);
        let (n_lo, n_hi) = ghash_mul(self.y_lo ^ x_lo, self.y_hi ^ x_hi, self.h_lo, self.h_hi);
        self.y_lo = n_lo;
        self.y_hi = n_hi;
    }

    /// Absorbs an arbitrary byte slice, zero-padding the final partial block to 16 bytes.
    fn absorb_padded(&mut self, data: &[u8]) {
        let (chunks, rem) = data.as_chunks::<16>();
        for chunk in chunks {
            self.absorb_block(chunk);
        }
        if !rem.is_empty() {
            let mut last = [0u8; 16];
            last[..rem.len()].copy_from_slice(rem);
            self.absorb_block(&last);
        }
    }

    /// Absorbs the GCM length block `be64(aad_len * 8) || be64(ct_len * 8)` and returns the
    /// raw GHASH output.
    fn finalize(mut self, aad_len: usize, ct_len: usize) -> [u8; 16] {
        let mut len_block = [0u8; 16];
        len_block[..8].copy_from_slice(&((aad_len as u64) * 8).to_be_bytes());
        len_block[8..].copy_from_slice(&((ct_len as u64) * 8).to_be_bytes());
        self.absorb_block(&len_block);
        poly_to_block(self.y_lo, self.y_hi)
    }
}

// ============================================================================
// PortableKey implementation
// ============================================================================

impl PortableKey {
    pub(crate) fn new(key: &[u8; KEY_LEN]) -> Self {
        let sk = expand_key(key);
        let mut h_bytes = encrypt_block(&sk, &[0u8; 16]);
        let (h_lo, h_hi) = block_to_poly(&h_bytes);
        zeroize(&mut h_bytes);
        Self { sk, h_lo, h_hi }
    }

    /// Computes `J0 = nonce || be32(1)` and encrypts it to form the tag mask `E_K(J0)`.
    #[inline]
    fn tag_mask(&self, nonce: &[u8; NONCE_LEN]) -> [u8; 16] {
        let mut j0 = [0u8; 16];
        j0[..NONCE_LEN].copy_from_slice(nonce);
        j0[15] = 1;
        encrypt_block(&self.sk, &j0)
    }

    /// Runs AES-256-CTR over `buf` starting at counter `2` (`inc32(J0)`).
    fn ctr_xor(&self, nonce: &[u8; NONCE_LEN], buf: &mut [u8]) {
        let mut ctr: u32 = 2;
        let (chunks, rem) = buf.as_chunks_mut::<64>();
        for chunk in chunks {
            let mut cbs = [[0u8; 16]; 4];
            for cb in &mut cbs {
                cb[..NONCE_LEN].copy_from_slice(nonce);
                cb[NONCE_LEN..].copy_from_slice(&ctr.to_be_bytes());
                ctr = ctr.wrapping_add(1);
            }
            let ks = encrypt_4blocks(&self.sk, &cbs);
            for (dst, src) in chunk.as_chunks_mut::<16>().0.iter_mut().zip(ks.iter()) {
                for (d, s) in dst.iter_mut().zip(src.iter()) {
                    *d ^= *s;
                }
            }
        }
        if !rem.is_empty() {
            let mut cbs = [[0u8; 16]; 4];
            for cb in &mut cbs {
                cb[..NONCE_LEN].copy_from_slice(nonce);
                cb[NONCE_LEN..].copy_from_slice(&ctr.to_be_bytes());
                ctr = ctr.wrapping_add(1);
            }
            let mut ks = encrypt_4blocks(&self.sk, &cbs);
            let ks_flat = ks.as_flattened();
            for (d, s) in rem.iter_mut().zip(ks_flat.iter()) {
                *d ^= *s;
            }
            zeroize(ks.as_flattened_mut());
        }
    }

    fn compute_tag(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], ct: &[u8]) -> [u8; TAG_LEN] {
        let mut ghash = PortableGhash::new(self.h_lo, self.h_hi);
        ghash.absorb_padded(aad);
        ghash.absorb_padded(ct);
        let mut tag = ghash.finalize(aad.len(), ct.len());
        let mut mask = self.tag_mask(nonce);
        for (t, m) in tag.iter_mut().zip(mask.iter()) {
            *t ^= *m;
        }
        zeroize(&mut mask);
        tag
    }

    pub(crate) fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        self.ctr_xor(nonce, buf);
        self.compute_tag(nonce, aad, buf)
    }

    pub(crate) fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadError> {
        let mut expected = self.compute_tag(nonce, aad, buf);
        let ok = ct_eq(&expected, tag);
        zeroize(&mut expected);
        if !ok {
            zeroize(buf);
            return Err(AeadError);
        }
        self.ctr_xor(nonce, buf);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies the Boyar–Peralta S-box against the algebraic GF(2^8) definition for all 256 inputs.
    #[test]
    fn sbox_all_256() {
        fn gf_mul(mut a: u8, mut b: u8) -> u8 {
            let mut p = 0u8;
            for _ in 0..8 {
                if b & 1 != 0 {
                    p ^= a;
                }
                let hi = a & 0x80;
                a <<= 1;
                if hi != 0 {
                    a ^= 0x1b;
                }
                b >>= 1;
            }
            p
        }
        fn ref_sbox(x: u8) -> u8 {
            let inv = if x == 0 {
                0
            } else {
                let mut r = 1u8;
                for _ in 0..254 {
                    r = gf_mul(r, x);
                }
                r
            };
            inv ^ inv.rotate_left(1)
                ^ inv.rotate_left(2)
                ^ inv.rotate_left(3)
                ^ inv.rotate_left(4)
                ^ 0x63
        }

        for chunk in (0u16..256).step_by(4) {
            let w = u32::from_le_bytes([
                chunk as u8,
                (chunk + 1) as u8,
                (chunk + 2) as u8,
                (chunk + 3) as u8,
            ]);
            let got = sub_word(w).to_le_bytes();
            for (i, &g) in got.iter().enumerate() {
                assert_eq!(g, ref_sbox((chunk as u8) + i as u8));
            }
        }
    }

    /// FIPS 197 Appendix C.3: AES-256 single-block encryption.
    #[test]
    fn fips197_aes256_block() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let sk = expand_key(&key);
        assert_eq!(encrypt_block(&sk, &pt), expected);

        // Verify all 4 parallel lanes independently.
        let blocks = [pt, [0u8; 16], [0xffu8; 16], expected];
        let out = encrypt_4blocks(&sk, &blocks);
        for i in 0..4 {
            assert_eq!(out[i], encrypt_block(&sk, &blocks[i]));
        }
    }

    /// Verifies `pack_blocks` and `unpack_blocks` are exact inverses.
    #[test]
    fn pack_unpack_roundtrip() {
        let mut blocks = [[0u8; 16]; 4];
        for (k, b) in blocks.iter_mut().enumerate() {
            for (i, byte) in b.iter_mut().enumerate() {
                *byte = ((k * 17 + i * 31 + 5) & 0xff) as u8;
            }
        }
        assert_eq!(unpack_blocks(pack_blocks(&blocks)), blocks);
    }

    /// Verifies `ghash_mul` against a straightforward bit-by-bit NIST SP 800-38D Algorithm 1.
    #[test]
    fn ghash_mul_matches_bit_by_bit() {
        fn ref_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
            let mut z = 0u128;
            let mut v = u128::from_be_bytes(*y);
            let xv = u128::from_be_bytes(*x);
            for i in 0..128 {
                if (xv >> (127 - i)) & 1 != 0 {
                    z ^= v;
                }
                let lsb = v & 1;
                v >>= 1;
                if lsb != 0 {
                    v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000;
                }
            }
            z.to_be_bytes()
        }

        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..128 {
            let mut x = [0u8; 16];
            let mut y = [0u8; 16];
            x[..8].copy_from_slice(&next().to_le_bytes());
            x[8..].copy_from_slice(&next().to_le_bytes());
            y[..8].copy_from_slice(&next().to_le_bytes());
            y[8..].copy_from_slice(&next().to_le_bytes());
            let (xl, xh) = block_to_poly(&x);
            let (yl, yh) = block_to_poly(&y);
            let (rl, rh) = ghash_mul(xl, xh, yl, yh);
            assert_eq!(poly_to_block(rl, rh), ref_mul(&x, &y));
        }
    }
}
