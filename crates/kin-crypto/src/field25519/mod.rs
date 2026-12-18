//! Arithmetic in GF(p), p = 2^255 - 19, shared by X25519 and Ed25519.
//!
//! Two interchangeable backends implement the same [`Fe`] API:
//!
//! * `fe32` — radix 2^25.5, ten signed 32-bit limbs and 32×32→64 products. Built for
//!   the Cortex-M0+ (no 64-bit multiply result, let alone 128-bit) and used on every target
//!   whose pointers are narrower than 64 bits.
//! * `fe51` — radix 2^51, five `u64` limbs and 64×64→128 products. Selected automatically on
//!   `target_pointer_width = "64"`, where it needs a quarter of the limb products.
//!
//! Both are safe code. The choice is a `cfg`, not a feature, so the same build can never mix
//! them. On 64-bit hosts the 32-bit backend is compiled for tests too, and a differential test
//! checks that both give byte-identical results.
//!
//! The backends provide the limb-level operations (`from_bytes`, `to_bytes`, `add`, `sub`,
//! `neg`, `mul`, `square`, `mul_small`, `cswap`, `cmov`); everything built on top of them
//! (exponentiation chains, square roots, comparisons, constants) is shared through
//! `impl_common!`, so it is literally the same code for both.
//!
//! # Constant time
//!
//! Neither backend branches on, or indexes memory by, limb values (see their module docs).
//! Functions that return `bool` compute it without early exits; whether *using* that bool is
//! safe is the caller's business (the curve code only branches on public data).

/// The backend-independent part of `Fe`, expanded inside each backend module.
macro_rules! impl_common {
    () => {
        /// Field elements are often secret (ladder state, scalars' images), so `Debug` never
        /// prints limbs.
        impl core::fmt::Debug for Fe {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("Fe(..)")
            }
        }

        impl Fe {
            /// 2.
            pub(crate) const TWO: Fe = Fe::from_bytes(&{
                let mut b = [0u8; 32];
                b[0] = 2;
                b
            });
            /// The Edwards curve constant d = -121665/121666 (RFC 8032 §5.1).
            pub const D: Fe = Fe::from_bytes(&[
                0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a,
                0x70, 0x00, 0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b,
                0xee, 0x6c, 0x03, 0x52,
            ]);
            /// 2·d, used by the Edwards addition formula.
            pub const D2: Fe = Fe::from_bytes(&[
                0x59, 0xf1, 0xb2, 0x26, 0x94, 0x9b, 0xd6, 0xeb, 0x56, 0xb1, 0x83, 0x82, 0x9a, 0x14,
                0xe0, 0x00, 0x30, 0xd1, 0xf3, 0xee, 0xf2, 0x80, 0x8e, 0x19, 0xe7, 0xfc, 0xdf, 0x56,
                0xdc, 0xd9, 0x06, 0x24,
            ]);
            /// A square root of -1: 2^((p-1)/4) mod p. Exists because p ≡ 1 (mod 4).
            pub const SQRT_M1: Fe = Fe::from_bytes(&[
                0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18,
                0x43, 0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f,
                0x80, 0x24, 0x83, 0x2b,
            ]);

            /// `self^(2^n)`: n successive squarings.
            fn sqn(&self, n: u32) -> Fe {
                let mut r = *self;
                for _ in 0..n {
                    r = r.square();
                }
                r
            }

            /// Computes `(z^(2^250 - 1), z^11)`, the shared prefix of [`Fe::invert`] and
            /// [`Fe::pow22523`].
            ///
            /// The addition chain is the one from the Curve25519 paper: build `z^(2^5-1)`, then
            /// repeatedly square-and-multiply to double the run of one-bits: `z^(2^10-1)`,
            /// `z^(2^20-1)`, `z^(2^40-1)`, `z^(2^50-1)`, `z^(2^100-1)`, `z^(2^200-1)`,
            /// `z^(2^250-1)`. Cost: 250 squarings + 10 multiplications, fixed (no dependence on z).
            fn pow_2_250_minus_1(&self) -> (Fe, Fe) {
                let z = self;
                let z2 = z.square(); //                         z^2
                let z9 = z2.sqn(2).mul(z); //                   z^8 · z = z^9
                let z11 = z9.mul(&z2); //                       z^11
                let z_5 = z11.square().mul(&z9); //             z^22 · z^9 = z^31 = z^(2^5 - 1)
                let z_10 = z_5.sqn(5).mul(&z_5); //             z^(2^10 - 1)
                let z_20 = z_10.sqn(10).mul(&z_10); //          z^(2^20 - 1)
                let z_40 = z_20.sqn(20).mul(&z_20); //          z^(2^40 - 1)
                let z_50 = z_40.sqn(10).mul(&z_10); //          z^(2^50 - 1)
                let z_100 = z_50.sqn(50).mul(&z_50); //         z^(2^100 - 1)
                let z_200 = z_100.sqn(100).mul(&z_100); //      z^(2^200 - 1)
                let z_250 = z_200.sqn(50).mul(&z_50); //        z^(2^250 - 1)
                (z_250, z11)
            }

            /// Multiplicative inverse by Fermat's little theorem: `z^(p-2) = z^-1` for z ≠ 0.
            /// Returns 0 for 0 (which X25519 relies on: RFC 7748 defines the output for z = 0
            /// as 0).
            ///
            /// `p - 2 = 2^255 - 21 = (2^250 - 1)·2^5 + 11`.
            pub fn invert(&self) -> Fe {
                let (z_250, z11) = self.pow_2_250_minus_1();
                z_250.sqn(5).mul(&z11)
            }

            /// `z^((p-5)/8) = z^(2^252 - 3)`, the exponent used for square roots
            /// (RFC 8032 §5.1.3).
            ///
            /// `2^252 - 3 = (2^250 - 1)·2^2 + 1`.
            pub fn pow22523(&self) -> Fe {
                let (z_250, _) = self.pow_2_250_minus_1();
                z_250.sqn(2).mul(self)
            }

            /// Square root of a ratio: returns `(true, x)` with `v·x² = u` if `u/v` is a square,
            /// else `(false, _)`. For `v = 0` it returns `(u == 0, 0)`.
            ///
            /// Method (RFC 8032 §5.1.3): since p ≡ 5 (mod 8), a candidate root of `u/v` is
            /// `x = (u/v)^((p+3)/8) = u·v³·(u·v⁷)^((p-5)/8)`, which avoids a separate inversion.
            /// Then `v·x²` is either `u` (done), `-u` (multiply x by √-1), or neither (no root).
            ///
            /// The returned root may be either of ±x; callers pick the sign they need. Constant
            /// time in the arithmetic, but used only on public data (point decoding).
            pub fn sqrt_ratio(u: &Fe, v: &Fe) -> (bool, Fe) {
                let v3 = v.square().mul(v);
                let v7 = v3.square().mul(v);
                let mut x = u.mul(&v3).mul(&u.mul(&v7).pow22523());
                let vx2 = v.mul(&x.square());
                let is_root = vx2.ct_eq(u);
                let is_neg_root = vx2.ct_eq(&u.neg());
                let x_i = x.mul(&Fe::SQRT_M1);
                x.cmov(&x_i, is_neg_root as u32);
                (is_root | is_neg_root, x)
            }

            /// Equality mod p, via the canonical encodings, without early exit.
            pub fn ct_eq(&self, rhs: &Fe) -> bool {
                crate::util::ct_eq(&self.to_bytes(), &rhs.to_bytes())
            }

            /// `true` if the element is 0 mod p.
            pub fn is_zero(&self) -> bool {
                let b = self.to_bytes();
                let mut acc = 0u8;
                for x in b {
                    acc |= x;
                }
                core::hint::black_box(acc) == 0
            }

            /// `true` if the canonical representative is odd. RFC 8032 calls odd x "negative"
            /// and stores this bit as the sign of the x-coordinate.
            pub fn is_negative(&self) -> bool {
                self.to_bytes()[0] & 1 == 1
            }
        }
    };
}

#[cfg(any(test, not(target_pointer_width = "64")))]
pub(crate) mod fe32;
#[cfg(target_pointer_width = "64")]
pub(crate) mod fe51;

/// An element of GF(2^255 - 19), in whichever representation suits the target.
///
/// This is an internal building block for X25519 and Ed25519. Its value is only defined modulo
/// p; compare elements with [`Fe::ct_eq`] or via [`Fe::to_bytes`], never limb by limb.
#[cfg(not(target_pointer_width = "64"))]
pub use fe32::Fe;
/// An element of GF(2^255 - 19), in whichever representation suits the target.
///
/// This is an internal building block for X25519 and Ed25519. Its value is only defined modulo
/// p; compare elements with [`Fe::ct_eq`] or via [`Fe::to_bytes`], never limb by limb.
#[cfg(target_pointer_width = "64")]
pub use fe51::Fe;

/// The same tests, run against every backend compiled into this build.
#[cfg(test)]
macro_rules! backend_tests {
    ($name:ident, $fe:path) => {
        mod $name {
            use $fe as Fe;

            /// p = 2^255 - 19, little-endian.
            const P: [u8; 32] = {
                let mut p = [0xffu8; 32];
                p[0] = 0xed;
                p[31] = 0x7f;
                p
            };

            fn small(n: u8) -> Fe {
                let mut b = [0u8; 32];
                b[0] = n;
                Fe::from_bytes(&b)
            }

            /// Deterministic pseudo-random field elements (xorshift), covering full-width limbs.
            fn samples() -> impl Iterator<Item = Fe> {
                let mut s = 0x9e37_79b9_7f4a_7c15u64;
                (0..64).map(move |_| {
                    let mut b = [0u8; 32];
                    for x in b.iter_mut() {
                        s ^= s << 13;
                        s ^= s >> 7;
                        s ^= s << 17;
                        *x = s as u8;
                    }
                    Fe::from_bytes(&b)
                })
            }

            #[test]
            fn canonical_encoding_of_values_at_least_p() {
                // p ≡ 0
                assert_eq!(Fe::from_bytes(&P).to_bytes(), [0u8; 32]);
                // p + 1 ≡ 1, ..., 2^255 - 1 = p + 18 ≡ 18
                for k in 1..=18u8 {
                    let mut b = P;
                    b[0] += k;
                    assert_eq!(Fe::from_bytes(&b).to_bytes(), small(k).to_bytes());
                }
                // p - 1 is already canonical and stays put.
                let mut pm1 = P;
                pm1[0] -= 1;
                assert_eq!(Fe::from_bytes(&pm1).to_bytes(), pm1);
                // Bit 255 is ignored.
                let mut b = [0u8; 32];
                b[0] = 5;
                b[31] = 0x80;
                assert_eq!(Fe::from_bytes(&b).to_bytes(), small(5).to_bytes());
            }

            #[test]
            fn negative_values_encode_canonically() {
                assert_eq!(Fe::ZERO.neg().to_bytes(), [0u8; 32]);
                let mut pm1 = P;
                pm1[0] -= 1;
                assert_eq!(Fe::ONE.neg().to_bytes(), pm1);
                assert_eq!(Fe::ZERO.sub(&Fe::ONE).to_bytes(), pm1);
                assert_eq!(Fe::ONE.neg().add(&Fe::ONE).to_bytes(), [0u8; 32]);
            }

            #[test]
            fn round_trip_bytes() {
                for a in samples() {
                    let b = a.to_bytes();
                    assert_eq!(Fe::from_bytes(&b).to_bytes(), b);
                    assert_eq!(b[31] & 0x80, 0);
                }
            }

            #[test]
            fn ring_identities() {
                let mut prev = Fe::ONE;
                for a in samples() {
                    let b = prev;
                    // square agrees with mul
                    assert!(a.square().ct_eq(&a.mul(&a)));
                    // (a + b)² = a² + 2ab + b²
                    let lhs = a.add(&b).square();
                    let rhs = a.square().add(&a.mul(&b).mul_small(2)).add(&b.square());
                    assert!(lhs.ct_eq(&rhs));
                    // (a - b)(a + b) = a² - b²
                    assert!(
                        a.sub(&b)
                            .mul(&a.add(&b))
                            .ct_eq(&a.square().sub(&b.square()))
                    );
                    // commutativity
                    assert!(a.mul(&b).ct_eq(&b.mul(&a)));
                    prev = a;
                }
                // (p - 1)² = 1
                assert!(Fe::ONE.neg().square().ct_eq(&Fe::ONE));
            }

            #[test]
            fn invert() {
                for a in samples() {
                    assert!(a.mul(&a.invert()).ct_eq(&Fe::ONE));
                }
                assert!(Fe::ONE.invert().ct_eq(&Fe::ONE));
                assert!(Fe::ONE.neg().invert().ct_eq(&Fe::ONE.neg()));
                assert!(Fe::ZERO.invert().is_zero());
                assert!(Fe::from_bytes(&P).invert().is_zero());
            }

            #[test]
            fn constants() {
                // SQRT_M1² = -1
                assert!(Fe::SQRT_M1.square().ct_eq(&Fe::ONE.neg()));
                // d · 121666 = -121665
                assert!(
                    Fe::D
                        .mul_small(121666)
                        .ct_eq(&small(0).sub(&Fe::ONE.mul_small(121665)))
                );
                assert!(Fe::D.add(&Fe::D).ct_eq(&Fe::D2));
            }

            #[test]
            fn sqrt_ratio_edge_cases() {
                // 0/1 → 0
                let (ok, x) = Fe::sqrt_ratio(&Fe::ZERO, &Fe::ONE);
                assert!(ok && x.is_zero());
                // u/0 with u ≠ 0 → no root; 0/0 → (true, 0)
                assert!(!Fe::sqrt_ratio(&Fe::ONE, &Fe::ZERO).0);
                let (ok, x) = Fe::sqrt_ratio(&Fe::ZERO, &Fe::ZERO);
                assert!(ok && x.is_zero());
                // 4/1 → ±2
                let (ok, x) = Fe::sqrt_ratio(&small(4), &Fe::ONE);
                assert!(ok && (x.ct_eq(&small(2)) || x.ct_eq(&small(2).neg())));
                // -1/1 → ±√-1 (exercises the "multiply by √-1" branch)
                let (ok, x) = Fe::sqrt_ratio(&Fe::ONE.neg(), &Fe::ONE);
                assert!(ok && x.square().ct_eq(&Fe::ONE.neg()));
                // 2 is not a square mod p (p ≡ 5 mod 8)
                assert!(!Fe::sqrt_ratio(&small(2), &Fe::ONE).0);
                // squares of random elements have roots; ratios too
                let mut prev = Fe::ONE;
                for a in samples() {
                    let (ok, x) = Fe::sqrt_ratio(&a.square(), &Fe::ONE);
                    assert!(ok && x.square().ct_eq(&a.square()));
                    let u = a.square().mul(&prev);
                    let (ok, x) = Fe::sqrt_ratio(&u, &prev);
                    assert!(ok && prev.mul(&x.square()).ct_eq(&u));
                    // a non-square times a square is a non-square
                    if !a.is_zero() {
                        assert!(!Fe::sqrt_ratio(&a.square().mul_small(2), &Fe::ONE).0);
                    }
                    prev = a;
                }
            }

            #[test]
            fn cswap_and_cmov() {
                let (a0, b0) = (small(3), small(7));
                let (mut a, mut b) = (a0, b0);
                Fe::cswap(&mut a, &mut b, 0);
                assert!(a.ct_eq(&a0) && b.ct_eq(&b0));
                Fe::cswap(&mut a, &mut b, 1);
                assert!(a.ct_eq(&b0) && b.ct_eq(&a0));
                let mut c = a0;
                c.cmov(&b0, 0);
                assert!(c.ct_eq(&a0));
                c.cmov(&b0, 1);
                assert!(c.ct_eq(&b0));
            }

            #[test]
            fn is_negative() {
                assert!(!Fe::ZERO.is_negative());
                assert!(Fe::ONE.is_negative());
                assert!(!Fe::ONE.neg().is_negative()); // p - 1 is even
            }
        }
    };
}

#[cfg(test)]
backend_tests!(tests_fe32, super::fe32::Fe);
#[cfg(all(test, target_pointer_width = "64"))]
backend_tests!(tests_fe51, super::fe51::Fe);

/// Differential test: the 64-bit backend must agree byte for byte with the 32-bit one.
#[cfg(all(test, target_pointer_width = "64"))]
mod differential {
    use super::{fe32::Fe as A, fe51::Fe as B};

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        /// Random bytes, with every 8th sample an edge case (all ones, near p, near 0).
        fn bytes(&mut self, i: usize) -> [u8; 32] {
            let mut b = [0u8; 32];
            for c in b.chunks_mut(8) {
                c.copy_from_slice(&self.next().to_le_bytes());
            }
            match i % 8 {
                0 => b = [0xff; 32],
                1 => {
                    b = [0xff; 32];
                    b[0] = 0xed - (self.next() % 20) as u8;
                    b[31] = 0x7f;
                }
                2 => {
                    b = [0; 32];
                    b[0] = self.next() as u8 % 20;
                }
                _ => {}
            }
            b
        }
    }

    fn same(a: &A, b: &B) {
        assert_eq!(a.to_bytes(), b.to_bytes());
    }

    #[test]
    fn backends_agree() {
        let mut rng = Rng(0x0123_4567_89ab_cdef);
        // Chained state exercises outputs of one operation as inputs of the next.
        let (mut ca, mut cb) = (A::ONE, B::ONE);
        for i in 0..2000 {
            let (x, y) = (rng.bytes(i), rng.bytes(i / 3));
            let (xa, ya, xb, yb) = (
                A::from_bytes(&x),
                A::from_bytes(&y),
                B::from_bytes(&x),
                B::from_bytes(&y),
            );
            same(&xa, &xb);
            same(&xa.mul(&ya), &xb.mul(&yb));
            same(&xa.square(), &xb.square());
            same(&xa.add(&ya), &xb.add(&yb));
            same(&xa.sub(&ya), &xb.sub(&yb));
            same(&xa.neg(), &xb.neg());
            same(&xa.mul_small(121665), &xb.mul_small(121665));
            same(&xa.mul_small(-7), &xb.mul_small(-7));
            assert_eq!(xa.is_negative(), xb.is_negative());
            assert_eq!(xa.is_zero(), xb.is_zero());
            let (ra, rb) = (A::sqrt_ratio(&xa, &ya), B::sqrt_ratio(&xb, &yb));
            assert_eq!(ra.0, rb.0);
            same(&ra.1, &rb.1);
            if i % 16 == 0 {
                same(&xa.invert(), &xb.invert());
                same(&xa.pow22523(), &xb.pow22523());
            }
            let c = (rng.next() & 1) as u32;
            let (mut pa, mut qa, mut pb, mut qb) = (xa, ya, xb, yb);
            A::cswap(&mut pa, &mut qa, c);
            B::cswap(&mut pb, &mut qb, c);
            same(&pa, &pb);
            same(&qa, &qb);
            // A chain of mixed operations, never re-encoded in between.
            ca = ca.mul(&xa).add(&ya).square().sub(&xa.neg()).mul_small(19);
            cb = cb.mul(&xb).add(&yb).square().sub(&xb.neg()).mul_small(19);
            same(&ca, &cb);
        }
        same(&A::D, &B::D);
        same(&A::D2, &B::D2);
        same(&A::SQRT_M1, &B::SQRT_M1);
        same(&A::TWO, &B::TWO);
    }
}
