//! X25519 Diffie-Hellman (RFC 7748).
//!
//! # The math
//!
//! Curve25519 is the Montgomery curve `v² = u³ + 486662·u² + u` over GF(2^255 - 19). X25519
//! works with the u-coordinate only: given a point's `u` and a scalar `k`, it computes the `u` of
//! `[k]P`. That is possible because `u([m+n]P)` can be computed from `u([m]P)`, `u([n]P)` and
//! `u([m-n]P)` ("differential addition"), and `u([2m]P)` from `u([m]P)` alone.
//!
//! The **Montgomery ladder** keeps two points `R0 = [m]P`, `R1 = [m+1]P` whose difference is
//! always `P` (known: it's the input `u`). Scanning `k`'s bits from the top, each step does one
//! differential addition and one doubling:
//!
//! * bit 0: `(R0, R1) ← ([2]R0, R0 + R1)` — i.e. `m ← 2m`
//! * bit 1: `(R0, R1) ← (R0 + R1, [2]R1)` — i.e. `m ← 2m + 1`
//!
//! Both cases do the same work on swapped inputs, so we implement one case and conditionally
//! swap `R0`/`R1` before and after it with a **constant-time swap** controlled by the bit. The
//! sequence of field operations is therefore identical for every scalar: no secret-dependent
//! branches or memory accesses. Points are kept projectively (`u = X/Z`) so the ladder needs no
//! inversions; one inversion at the end recovers `u`.
//!
//! Every 32-byte string is accepted as an input `u` (RFC 7748 §5): the top bit is ignored, values
//! ≥ p are reduced, and points on the quadratic twist are processed like any other. Inputs of low
//! order give an all-zero output; [`dh`] detects that case.

use crate::field25519::Fe;

/// Length of X25519 scalars, u-coordinates and shared secrets.
pub const KEY_LEN: usize = 32;

/// u-coordinate of the standard base point (RFC 7748 §4.1).
const BASE_U: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// `(A - 2) / 4` for A = 486662; the constant in the ladder's doubling formula.
const A24: i32 = 121665;

/// Applies RFC 7748 "decodeScalar25519" clamping in place: clear the 3 low bits (multiple of the
/// cofactor 8, so small-order components of the input point are killed), clear bit 255 and set
/// bit 254 (fixed bit length, so the ladder always runs 255 steps and the result never depends on
/// the position of the scalar's top bit).
pub(crate) fn clamp(k: &mut [u8; 32]) {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

/// RFC 7748 X25519: `u([clamp(scalar)] · P)` where `u(P) = u` (top bit of `u` masked).
///
/// Returns all zeros if `u` is a low-order point; use [`dh`] to reject that case.
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    clamp(&mut k);
    let x1 = Fe::from_bytes(u);

    // R0 = (x2 : z2) starts at the point at infinity (1 : 0), R1 = (x3 : z3) at P (u : 1).
    let mut x2 = Fe::ONE;
    let mut z2 = Fe::ZERO;
    let mut x3 = x1;
    let mut z3 = Fe::ONE;
    let mut swap = 0u32;

    // Bit 255 is always 0 after clamping, so start at bit 254 (RFC 7748 §5).
    for t in (0..255).rev() {
        let k_t = ((k[t / 8] >> (t % 8)) & 1) as u32;
        // Swap lazily: only when this bit differs from the previous one. Equivalent to "swap,
        // step, swap back" but with one cswap per step.
        swap ^= k_t;
        Fe::cswap(&mut x2, &mut x3, swap);
        Fe::cswap(&mut z2, &mut z3, swap);
        swap = k_t;

        // One ladder step (RFC 7748 §5, from Montgomery's formulas):
        //   R1 ← R0 + R1   (differential addition, difference P = (x1 : 1))
        //   R0 ← [2]R0     (doubling)
        let a = x2.add(&z2);
        let aa = a.square();
        let b = x2.sub(&z2);
        let bb = b.square();
        let e = aa.sub(&bb); // = 4·x2·z2
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add(&cb).square();
        z3 = x1.mul(&da.sub(&cb).square());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add(&e.mul_small(A24)));
    }
    Fe::cswap(&mut x2, &mut x3, swap);
    Fe::cswap(&mut z2, &mut z3, swap);

    // u = X/Z. If Z = 0 (the result is the point at infinity, from a low-order input),
    // invert(0) = 0 and the output is 0, as RFC 7748 specifies.
    let out = x2.mul(&z2.invert()).to_bytes();
    crate::util::zeroize(&mut k);
    out
}

/// X25519 with the base point (u = 9): the public key for a secret scalar.
pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    x25519(scalar, &BASE_U)
}

/// Noise-style DH: returns None if the result is all zeros (low-order point), checked in constant
/// time.
///
/// An all-zero result means the peer's public key had small order, so the "shared secret" is
/// known to anyone and contributes nothing; protocols must abort (RFC 7748 §6.1). The zero test
/// reads every byte without early exit, so it leaks nothing beyond the (public) yes/no outcome.
pub fn dh(secret: &[u8; 32], public: &[u8; 32]) -> Option<[u8; 32]> {
    let out = x25519(secret, public);
    let mut acc = 0u8;
    for b in out {
        acc |= b;
    }
    if core::hint::black_box(acc) == 0 {
        None
    } else {
        Some(out)
    }
}
