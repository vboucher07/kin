//! Ed25519 signatures (RFC 8032), plus conversion of Ed25519 keys to X25519.
//!
//! # The curve
//!
//! edwards25519 is the twisted Edwards curve `-x² + y² = 1 + d·x²·y²` over GF(2^255 - 19) with
//! `d = -121665/121666`. It is birationally equivalent to Curve25519 (the X25519 curve) via
//! `u = (1 + y)/(1 - y)`. Its group has order `8·L` where L is the prime
//! `2^252 + 27742317777372353535851937790883648493`; the base point B has order L.
//!
//! Points are kept in **extended coordinates** `(X : Y : Z : T)` with `x = X/Z`, `y = Y/Z`,
//! `x·y = T/Z` (Hisil–Wong–Carter–Dawson 2008). The addition formula from RFC 8032 §5.1.4 is
//! *complete*: it is correct for every pair of points, including doubling and the identity, so
//! the constant-time code never needs special cases.
//!
//! # Signing (RFC 8032 §5.1.6)
//!
//! From the 32-byte seed: `h = SHA-512(seed)`; the secret scalar `a` is `h[0..32]` clamped like an
//! X25519 key, and `prefix = h[32..64]`. The public key is `A = [a]B`, encoded. To sign `M`:
//!
//! ```text
//! r = SHA-512(prefix ‖ M) mod L          (deterministic nonce)
//! R = [r]B
//! k = SHA-512(R ‖ A ‖ M) mod L
//! S = (r + k·a) mod L
//! signature = R ‖ S
//! ```
//!
//! Secrets here are `a`, `prefix`, `r` and everything derived from them before `S` is published,
//! so `[r]B`, `[a]B` and the scalar arithmetic are constant time (see [`mul_ct`], [`Scalar`]).
//!
//! # Verification (RFC 8032 §5.1.7)
//!
//! Check `[S]B = R + [k]A`, written as `[S]B + [k](-A) == R`. Everything involved is public, so
//! this uses a faster variable-time double-scalar multiplication ([`double_mul_vartime`]).
//! Encodings are checked strictly: `S < L`, and A and R must be canonical, valid points.

use crate::field25519::Fe;
use crate::sha512::{Sha512, sha512};

/// Length of an encoded public key.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of a signature (`R ‖ S`).
pub const SIGNATURE_LEN: usize = 64;
/// Length of a secret seed.
pub const SEED_LEN: usize = 32;

// ---------------------------------------------------------------------------------------------
// Points
// ---------------------------------------------------------------------------------------------

/// A point in extended coordinates: `x = X/Z`, `y = Y/Z`, `T = X·Y/Z`.
#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

/// A point prepared as the right-hand operand of an addition:
/// `(Y + X, Y - X, 2Z, 2d·T)`. Precomputing these saves work when a point is added many times
/// (table entries).
#[derive(Clone, Copy)]
struct Cached {
    y_plus_x: Fe,
    y_minus_x: Fe,
    z2: Fe,
    t2d: Fe,
}

impl Cached {
    /// The identity (0, 1) in cached form: (1, 1, 2, 0).
    const IDENTITY: Cached = Cached {
        y_plus_x: Fe::ONE,
        y_minus_x: Fe::ONE,
        z2: Fe::TWO,
        t2d: Fe::ZERO,
    };

    /// Constant-time `self = src` if `choice == 1`.
    fn cmov(&mut self, src: &Cached, choice: u32) {
        self.y_plus_x.cmov(&src.y_plus_x, choice);
        self.y_minus_x.cmov(&src.y_minus_x, choice);
        self.z2.cmov(&src.z2, choice);
        self.t2d.cmov(&src.t2d, choice);
    }
}

impl Point {
    /// The neutral element (0, 1).
    const IDENTITY: Point = Point {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    /// The base point B (RFC 8032 §5.1): y = 4/5, x even.
    const BASE: Point = Point {
        x: Fe::from_bytes(&[
            0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7,
            0x2c, 0x69, 0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd,
            0xd3, 0x36, 0x69, 0x21,
        ]),
        y: Fe::from_bytes(&[
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66,
        ]),
        z: Fe::ONE,
        t: Fe::from_bytes(&[
            0xa3, 0xdd, 0xb7, 0xa5, 0xb3, 0x8a, 0xde, 0x6d, 0xf5, 0x52, 0x51, 0x77, 0x80, 0x9f,
            0xf0, 0x20, 0x7d, 0xe3, 0xab, 0x64, 0x8e, 0x4e, 0xea, 0x66, 0x65, 0x76, 0x8b, 0xd7,
            0x0f, 0x5f, 0x87, 0x67,
        ]),
    };

    fn to_cached(self) -> Cached {
        Cached {
            y_plus_x: self.y.add(&self.x),
            y_minus_x: self.y.sub(&self.x),
            z2: self.z.add(&self.z),
            t2d: self.t.mul(&Fe::D2),
        }
    }

    /// `self + q` with the complete addition formula (RFC 8032 §5.1.4, "add-2008-hwcd-3"):
    ///
    /// ```text
    /// A = (Y1-X1)(Y2-X2)   B = (Y1+X1)(Y2+X2)   C = T1·2d·T2   D = Z1·2Z2
    /// E = B-A   F = D-C   G = D+C   H = B+A
    /// X3 = E·F  Y3 = G·H  T3 = E·H  Z3 = F·G
    /// ```
    /// 8 multiplications given the cached operand.
    fn add(&self, q: &Cached) -> Point {
        let a = self.y.sub(&self.x).mul(&q.y_minus_x);
        let b = self.y.add(&self.x).mul(&q.y_plus_x);
        let c = self.t.mul(&q.t2d);
        let d = self.z.mul(&q.z2);
        let e = b.sub(&a);
        let f = d.sub(&c);
        let g = d.add(&c);
        let h = b.add(&a);
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    /// `[2]self` (RFC 8032 §5.1.4, "dbl-2008-hwcd"); doesn't need T on input.
    ///
    /// ```text
    /// A = X1²   B = Y1²   C = 2·Z1²   H = A+B   E = H-(X1+Y1)²   G = A-B   F = C+G
    /// X3 = E·F  Y3 = G·H  T3 = E·H  Z3 = F·G
    /// ```
    /// 4 squarings + 4 multiplications.
    fn double(&self) -> Point {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square().mul_small(2);
        let h = a.add(&b);
        let e = h.sub(&self.x.add(&self.y).square());
        let g = a.sub(&b);
        let f = c.add(&g);
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    /// RFC 8032 §5.1.2 encoding: y as 255 bits little-endian, with the "sign" (low bit) of x in
    /// bit 255.
    fn compress(&self) -> [u8; 32] {
        let zinv = self.z.invert();
        let x = self.x.mul(&zinv);
        let y = self.y.mul(&zinv);
        let mut out = y.to_bytes();
        out[31] |= (x.is_negative() as u8) << 7;
        out
    }

    /// Strict RFC 8032 §5.1.3 decoding. Rejects y ≥ p (non-canonical), points not on the curve,
    /// and x = 0 with the sign bit set (the other non-canonical encoding). Variable time: only
    /// used on public keys and signatures.
    ///
    /// From the curve equation, `x² = (y² - 1) / (d·y² + 1)`; the denominator is never zero
    /// because d is not a square. Take the square root with [`Fe::sqrt_ratio`] and pick the root
    /// whose low bit matches the sign bit.
    fn decompress(bytes: &[u8; 32]) -> Option<Point> {
        let sign = bytes[31] >> 7;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y = Fe::from_bytes(&y_bytes);
        if y.to_bytes() != y_bytes {
            return None; // y >= p
        }
        let yy = y.square();
        let u = yy.sub(&Fe::ONE);
        let v = yy.mul(&Fe::D).add(&Fe::ONE);
        let (is_square, mut x) = Fe::sqrt_ratio(&u, &v);
        if !is_square {
            return None;
        }
        if x.is_zero() && sign == 1 {
            return None;
        }
        if x.is_negative() as u8 != sign {
            x = x.neg();
        }
        Some(Point {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        })
    }
}

/// Builds the table `[0]P, [1]P, ..., [15]P` (cached form) for 4-bit windows.
fn window_table(p: &Point) -> [Cached; 16] {
    let mut table = [Cached::IDENTITY; 16];
    let p_cached = p.to_cached();
    table[1] = p_cached;
    let mut acc = *p;
    for entry in table.iter_mut().skip(2) {
        acc = acc.add(&p_cached);
        *entry = acc.to_cached();
    }
    table
}

/// The 4-bit digit `i` (0..64) of a little-endian 256-bit scalar.
fn nibble(s: &[u8; 32], i: usize) -> u8 {
    (s[i / 2] >> ((i % 2) * 4)) & 15
}

/// Constant-time `[s]P` for a secret scalar `s` (any 256-bit value).
///
/// Fixed 4-bit windows, most significant first: `Q ← [16]Q + [digit]P`, 64 times. The table
/// entry for each digit is fetched by reading **all 16 entries** and keeping the matching one with
/// a masked move, so the memory access pattern doesn't depend on the digit. Digit 0 selects the
/// identity, and the complete addition formula handles it like any other point, so every
/// iteration does exactly 4 doublings and 1 addition.
///
/// Cost: 14 additions for the table, 256 doublings, 64 additions. The table is built at run time
/// (16 × 160 bytes on the stack) instead of a large precomputed table in flash, which matters on
/// 128 KB parts.
fn mul_ct(p: &Point, s: &[u8; 32]) -> Point {
    let table = window_table(p);
    let mut q = Point::IDENTITY;
    for i in (0..64).rev() {
        q = q.double().double().double().double();
        let digit = nibble(s, i) as u32;
        let mut entry = Cached::IDENTITY;
        for (j, candidate) in table.iter().enumerate() {
            // 1 if j == digit else 0, without a comparison branch: (j ^ digit) - 1 underflows
            // (sets the top bit) only when j ^ digit == 0.
            let eq = ((j as u32 ^ digit).wrapping_sub(1)) >> 31;
            entry.cmov(candidate, core::hint::black_box(eq));
        }
        q = q.add(&entry);
    }
    q
}

/// `[a]B + [b]P`, **variable time** (table lookups indexed by scalar digits, skipped additions
/// for zero digits). Only for verification, where `a`, `b` and `P` are all public.
///
/// Uses Straus's trick: one shared chain of doublings for both scalars, 4-bit windows each.
fn double_mul_vartime(a: &[u8; 32], b: &[u8; 32], p: &Point) -> Point {
    let table_b = window_table(&Point::BASE);
    let table_p = window_table(p);
    let mut q = Point::IDENTITY;
    for i in (0..64).rev() {
        q = q.double().double().double().double();
        let da = nibble(a, i) as usize;
        if da != 0 {
            q = q.add(&table_b[da]);
        }
        let db = nibble(b, i) as usize;
        if db != 0 {
            q = q.add(&table_p[db]);
        }
    }
    q
}

// ---------------------------------------------------------------------------------------------
// Scalars mod L
// ---------------------------------------------------------------------------------------------

/// Arithmetic mod L = 2^252 + 27742317777372353535851937790883648493 on 32-bit words.
///
/// Signing needs two things: reduce a 512-bit hash mod L, and compute `(r + k·a) mod L`. Both
/// are done the same way: form the full 512-bit integer (for `k·a`, by an 8×8-word schoolbook
/// multiplication) and reduce it with **binary long division**:
///
/// ```text
/// rem = 0
/// for each bit of x, most significant first:
///     rem = 2·rem + bit          (rem < L before, so rem < 2L after)
///     if rem >= L: rem -= L      (done as: t = rem - L; keep t iff no borrow, by mask)
/// ```
///
/// After the loop `rem = x mod L`. It's 512 iterations of an 8-word shift and an 8-word
/// subtract (a few tens of thousands of simple operations, small next to one scalar
/// multiplication), it is obviously constant time (fixed iteration count, the "if" is a mask),
/// and it needs no precomputed constants besides L itself, which keeps it easy to review.
struct Scalar;

/// L as eight little-endian 32-bit words.
const L_WORDS: [u32; 8] = [
    0x5cf5d3ed, 0x5812631a, 0xa2f79cd6, 0x14def9de, 0x00000000, 0x00000000, 0x00000000, 0x10000000,
];

impl Scalar {
    /// `x mod L` for a 512-bit little-endian `x` (16 words), constant time.
    fn reduce_words(x: &[u32; 16]) -> [u8; 32] {
        let mut rem = [0u32; 8];
        for bit in (0..512).rev() {
            // rem = 2·rem + bit. rem < L < 2^253, so nothing shifts out of the top word.
            let mut carry = (x[bit / 32] >> (bit % 32)) & 1;
            for w in rem.iter_mut() {
                let next = *w >> 31;
                *w = (*w << 1) | carry;
                carry = next;
            }
            // t = rem - L, with borrow.
            let mut t = [0u32; 8];
            let mut borrow = 0u64;
            for i in 0..8 {
                let d = (rem[i] as u64)
                    .wrapping_sub(L_WORDS[i] as u64)
                    .wrapping_sub(borrow);
                t[i] = d as u32;
                borrow = d >> 63; // 1 iff the subtraction went negative
            }
            // keep = all-ones iff no final borrow, i.e. rem >= L.
            let keep = core::hint::black_box((borrow as u32).wrapping_sub(1));
            for i in 0..8 {
                rem[i] = (t[i] & keep) | (rem[i] & !keep);
            }
        }
        let mut out = [0u8; 32];
        for (i, w) in rem.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// `x mod L` for a 64-byte little-endian `x` (a SHA-512 output), constant time.
    fn reduce64(x: &[u8; 64]) -> [u8; 32] {
        let mut w = [0u32; 16];
        for (i, word) in w.iter_mut().enumerate() {
            *word = u32::from_le_bytes([x[4 * i], x[4 * i + 1], x[4 * i + 2], x[4 * i + 3]]);
        }
        let out = Self::reduce_words(&w);
        w.fill(0);
        core::hint::black_box(&w);
        out
    }

    /// `(r + k·a) mod L`, constant time. Inputs are any 256-bit values (`r`, `k` < L here and
    /// `a` < 2^255, so `r + k·a` < 2^509 fits in 512 bits).
    fn mul_add(k: &[u8; 32], a: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        let kw = words8(k);
        let aw = words8(a);
        let rw = words8(r);
        // Schoolbook product: p = k·a (16 words). Each step's
        // p[i+j] + k[i]·a[j] + carry ≤ (2^32-1) + (2^32-1)² + (2^32-1) = 2^64 - 1: no overflow.
        let mut p = [0u32; 16];
        for i in 0..8 {
            let mut carry = 0u64;
            for j in 0..8 {
                let t = p[i + j] as u64 + kw[i] as u64 * aw[j] as u64 + carry;
                p[i + j] = t as u32;
                carry = t >> 32;
            }
            p[i + 8] = carry as u32;
        }
        // p += r
        let mut carry = 0u64;
        for i in 0..16 {
            let t = p[i] as u64 + if i < 8 { rw[i] as u64 } else { 0 } + carry;
            p[i] = t as u32;
            carry = t >> 32;
        }
        let out = Self::reduce_words(&p);
        p.fill(0);
        core::hint::black_box(&p);
        out
    }

    /// `true` if `s < L` (canonical). Variable time; for the public S of a signature.
    fn is_canonical(s: &[u8; 32]) -> bool {
        let w = words8(s);
        for i in (0..8).rev() {
            if w[i] != L_WORDS[i] {
                return w[i] < L_WORDS[i];
            }
        }
        false // s == L
    }
}

fn words8(b: &[u8; 32]) -> [u32; 8] {
    let mut w = [0u32; 8];
    for (i, word) in w.iter_mut().enumerate() {
        *word = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
    }
    w
}

// ---------------------------------------------------------------------------------------------
// Keys, signing, verification
// ---------------------------------------------------------------------------------------------

/// An Ed25519 signing key (an identity's secret).
///
/// Holds the seed, the expanded secret scalar and nonce prefix, and the public key. `Debug`
/// shows only the public key; all secret fields are overwritten with zeros on drop.
pub struct SigningKey {
    seed: [u8; 32],
    /// Clamped `SHA-512(seed)[0..32]`: the secret scalar `a`.
    scalar: [u8; 32],
    /// `SHA-512(seed)[32..64]`: mixed into every nonce.
    prefix: [u8; 32],
    public: [u8; 32],
}

impl SigningKey {
    /// Expands a 32-byte seed (RFC 8032 §5.1.5) and computes the public key `[a]B`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut h = sha512(seed);
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&h[..32]);
        // Same clamping as X25519: multiple of 8, bit 254 set, bit 255 clear.
        crate::x25519::clamp(&mut scalar);
        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&h[32..]);
        crate::util::zeroize(&mut h);
        let public = mul_ct(&Point::BASE, &scalar).compress();
        SigningKey {
            seed: *seed,
            scalar,
            prefix,
            public,
        }
    }

    /// The encoded public key `A = [a]B`.
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// Deterministic RFC 8032 signature of `msg`: `R ‖ S`.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        // r = SHA-512(prefix ‖ M) mod L
        let mut hasher = Sha512::new();
        hasher.update(&self.prefix);
        hasher.update(msg);
        let mut digest = hasher.finalize();
        let mut r = Scalar::reduce64(&digest);
        // R = [r]B
        let big_r = mul_ct(&Point::BASE, &r).compress();
        // k = SHA-512(R ‖ A ‖ M) mod L (public: derived from public values only)
        let mut hasher = Sha512::new();
        hasher.update(&big_r);
        hasher.update(&self.public);
        hasher.update(msg);
        let k = Scalar::reduce64(&hasher.finalize());
        // S = (r + k·a) mod L
        let s = Scalar::mul_add(&k, &self.scalar, &r);
        crate::util::zeroize(&mut digest);
        crate::util::zeroize(&mut r);

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&big_r);
        sig[32..].copy_from_slice(&s);
        sig
    }

    /// X25519 secret derived from this identity (clamped SHA-512(seed)[..32]).
    ///
    /// This is the same scalar `a` used for signing, so `x25519_base(to_x25519_secret())` equals
    /// [`public_key_to_x25519`] of the public key: anyone holding the Ed25519 public key can do
    /// Diffie-Hellman with this identity (docs/milestone-1.md, Q2).
    pub fn to_x25519_secret(&self) -> [u8; 32] {
        self.scalar
    }

    /// Derives a domain-separated secret key of `out.len()` bytes from this signing key's seed
    /// via keyed BLAKE2s in counter mode (e.g. for an associated ML-KEM-768 keypair).
    pub fn derive_subkey(&self, domain: &[u8], out: &mut [u8]) {
        let mut block = [0u8; 32];
        for (idx, chunk) in out.chunks_mut(32).enumerate() {
            let mut h = crate::blake2s::Blake2s::new_keyed(&self.seed, 32);
            h.update(domain);
            h.update(&(idx as u32).to_le_bytes());
            h.finalize(&mut block);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        crate::util::zeroize(&mut block);
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        crate::util::zeroize(&mut self.seed);
        crate::util::zeroize(&mut self.scalar);
        crate::util::zeroize(&mut self.prefix);
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("public_key", &self.public)
            .finish_non_exhaustive()
    }
}

/// Strict RFC 8032 verification: reject non-canonical S (S >= L), non-canonical/invalid A or R
/// encodings; cofactorless equation [S]B = R + [k]A.
///
/// Variable time: every input is public.
///
/// R is checked by computing `R' = [S]B - [k]A` and comparing `encode(R')` with the R bytes.
/// Encodings of points are canonical, so this accepts exactly when R is a valid canonical
/// encoding of the point R' — which is the strict decode-then-compare check, without having to
/// decode R. Small-order (and mixed-order) public keys are not rejected: RFC 8032 doesn't, and
/// for such keys the equation is still binding on the message.
pub fn verify(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    #[cfg(feature = "verify-memo")]
    {
        crate::verify_memo::verify(public_key, msg, sig, verify_uncached)
    }
    #[cfg(not(feature = "verify-memo"))]
    {
        verify_uncached(public_key, msg, sig)
    }
}

fn verify_uncached(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut big_r = [0u8; 32];
    big_r.copy_from_slice(&sig[..32]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&sig[32..]);
    if !Scalar::is_canonical(&s) {
        return false;
    }
    let Some(a) = Point::decompress(public_key) else {
        return false;
    };
    let mut hasher = Sha512::new();
    hasher.update(&big_r);
    hasher.update(public_key);
    hasher.update(msg);
    let k = Scalar::reduce64(&hasher.finalize());

    let neg_a = Point {
        x: a.x.neg(),
        y: a.y,
        z: a.z,
        t: a.t.neg(),
    };
    let r_check = double_mul_vartime(&s, &k, &neg_a);
    r_check.compress() == big_r
}

/// Birational map Edwards y -> Montgomery u = (1+y)/(1-y). None if the key doesn't decode or is
/// low-order/identity.
///
/// A point has small order iff `[8]P` is the identity (the group order is 8·L, so the small-order
/// points are exactly those killed by the cofactor). The identity has y = 1, where the map is
/// undefined, and the other small-order points would give a degenerate X25519 key that `dh()`
/// rejects anyway, so all of them are refused here.
pub fn public_key_to_x25519(public_key: &[u8; 32]) -> Option<[u8; 32]> {
    let a = Point::decompress(public_key)?;
    let a8 = a.double().double().double();
    // [8]A is the identity (0, 1) iff X = 0: the only other point with x = 0 is (0, -1), of
    // order 2, and [8]A can't have order 2.
    if a8.x.is_zero() {
        return None;
    }
    // y = Y/Z, so u = (Z + Y)/(Z - Y). Z - Y ≠ 0 since y ≠ 1.
    let u = a.z.add(&a.y).mul(&a.z.sub(&a.y).invert());
    Some(u.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_point_is_on_curve_and_encodes() {
        let b = Point::BASE;
        // -x² + y² = 1 + d x² y²
        let (xx, yy) = (b.x.square(), b.y.square());
        let lhs = yy.sub(&xx);
        let rhs = Fe::ONE.add(&Fe::D.mul(&xx).mul(&yy));
        assert!(lhs.ct_eq(&rhs));
        assert!(b.t.ct_eq(&b.x.mul(&b.y)));
        let mut enc = [0x66u8; 32];
        enc[0] = 0x58;
        assert_eq!(b.compress(), enc);
        assert!(Point::decompress(&enc).unwrap().x.ct_eq(&b.x));
    }

    #[test]
    fn base_point_has_order_l() {
        let mut l = [0u8; 32];
        for (i, w) in L_WORDS.iter().enumerate() {
            l[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        assert_eq!(
            mul_ct(&Point::BASE, &l).compress(),
            Point::IDENTITY.compress()
        );
        let mut lm1 = l;
        lm1[0] -= 1;
        // [L-1]B = -B
        let neg_b = mul_ct(&Point::BASE, &lm1);
        assert_eq!(
            neg_b.add(&Point::BASE.to_cached()).compress(),
            Point::IDENTITY.compress()
        );
    }

    #[test]
    fn double_matches_add() {
        let p = mul_ct(&Point::BASE, &[0x37; 32]);
        assert_eq!(p.double().compress(), p.add(&p.to_cached()).compress());
        assert_eq!(p.add(&Cached::IDENTITY).compress(), p.compress());
    }

    #[test]
    fn vartime_matches_ct() {
        let a = [0x11u8; 32];
        let b = [0x0fu8; 32];
        let p = mul_ct(&Point::BASE, &[0x5a; 32]);
        let expect = mul_ct(&Point::BASE, &a).add(&mul_ct(&p, &b).to_cached());
        assert_eq!(double_mul_vartime(&a, &b, &p).compress(), expect.compress());
    }

    fn le_from_u128(v: u128) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..16].copy_from_slice(&v.to_le_bytes());
        b
    }

    #[test]
    fn scalar_reduction() {
        let mut l = [0u8; 32];
        for (i, w) in L_WORDS.iter().enumerate() {
            l[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        // L mod L = 0, (L + 5) mod L = 5, small values unchanged
        let mut x = [0u8; 64];
        x[..32].copy_from_slice(&l);
        assert_eq!(Scalar::reduce64(&x), [0u8; 32]);
        x[0] += 5;
        assert_eq!(Scalar::reduce64(&x), le_from_u128(5));
        let mut y = [0u8; 64];
        y[0] = 200;
        assert_eq!(Scalar::reduce64(&y), le_from_u128(200));
        // small products
        let p = Scalar::mul_add(
            &le_from_u128(1 << 40),
            &le_from_u128(12345),
            &le_from_u128(7),
        );
        assert_eq!(p, le_from_u128((1u128 << 40) * 12345 + 7));
        // (L-1)·(L-1) + 0 ≡ 1
        let mut lm1 = l;
        lm1[0] -= 1;
        assert_eq!(Scalar::mul_add(&lm1, &lm1, &[0u8; 32]), le_from_u128(1));
        // 2^512 - 1 mod L, cross-checked: (2^256 - 1)·(2^256 - 1) + 2·(2^256 - 1) = 2^512 - 1
        let ones = [0xffu8; 32];
        let a = Scalar::reduce64(&[0xff; 64]);
        let ones_red = Scalar::reduce64(&{
            let mut t = [0u8; 64];
            t[..32].copy_from_slice(&ones);
            t
        });
        let two_ones = Scalar::mul_add(&le_from_u128(2), &ones_red, &[0u8; 32]);
        assert_eq!(Scalar::mul_add(&ones, &ones, &two_ones), a);
        // canonical check
        assert!(!Scalar::is_canonical(&l));
        assert!(Scalar::is_canonical(&lm1));
        assert!(!Scalar::is_canonical(&ones));
    }

    #[test]
    fn debug_hides_secrets() {
        use core::fmt::Write;
        // Fixed buffer: the crate is no_std without alloc, even in unit tests.
        struct Buf([u8; 512], usize);
        impl Write for Buf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let end = self.1 + s.len();
                self.0
                    .get_mut(self.1..end)
                    .ok_or(core::fmt::Error)?
                    .copy_from_slice(s.as_bytes());
                self.1 = end;
                Ok(())
            }
        }
        let sk = SigningKey::from_seed(&[0xab; 32]);
        let mut b = Buf([0; 512], 0);
        write!(b, "{sk:?}").unwrap();
        let s = core::str::from_utf8(&b.0[..b.1]).unwrap();
        assert!(s.starts_with("SigningKey { public_key:"));
        assert!(!s.contains("seed") && !s.contains("scalar") && !s.contains("prefix"));
    }
}
