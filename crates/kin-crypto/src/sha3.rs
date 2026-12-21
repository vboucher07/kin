//! SHA-3 and SHAKE (`Keccak-f[1600]`), as specified in FIPS 202.
//!
//! Provides:
//! - [`Sha3_256`] (rate 136 bytes, 32-byte digest)
//! - [`Sha3_512`] (rate 72 bytes, 64-byte digest)
//! - [`Shake128`] / [`Shake128Reader`] (rate 168 bytes, extendable output)
//! - [`Shake256`] / [`Shake256Reader`] (rate 136 bytes, extendable output)
//!
//! Every operation in `keccak_f1600` is a fixed sequence of bitwise XORs, ANDs, NOTs and
//! constant-distance rotations on `u64` lanes, with no secret-dependent branches, memory indices,
//! or multiplications — constant time on every CPU including Cortex-M0+, with no `unsafe` and no
//! heap allocation.
//!
//! All sponge states wipe themselves on drop and print nothing secret in `Debug`.

use core::fmt;

/// `Keccak-f[1600]` round constants (FIPS 202 §3.2.5).
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation offsets for the 24-step Rho/Pi cycle starting at lane `(1, 0)`.
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// Lane destination indices for the 24-step Rho/Pi cycle starting at lane `1`.
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// The 24-round `Keccak-f[1600]` permutation on a 25-lane state (FIPS 202 §3.3).
pub(crate) fn keccak_f1600(a: &mut [u64; 25]) {
    for &rc in &RC {
        // Theta.
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                a[y + x] ^= d;
            }
        }

        // Rho and Pi.
        let mut last = a[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = a[j];
            a[j] = last.rotate_left(RHO[i]);
            last = tmp;
        }

        // Chi.
        for y in (0..25).step_by(5) {
            let t = [a[y], a[y + 1], a[y + 2], a[y + 3], a[y + 4]];
            for x in 0..5 {
                a[y + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }

        // Iota.
        a[0] ^= rc;
    }
}

/// XORs a single byte into the little-endian byte view of `state` at index `idx < 200`.
#[inline(always)]
fn xor_byte(state: &mut [u64; 25], idx: usize, byte: u8) {
    state[idx / 8] ^= u64::from(byte) << ((idx % 8) * 8);
}

/// Reads a single byte from the little-endian byte view of `state` at index `idx < 200`.
#[inline(always)]
fn read_byte(state: &[u64; 25], idx: usize) -> u8 {
    (state[idx / 8] >> ((idx % 8) * 8)) as u8
}

/// Internal Keccak sponge parameterized by byte rate `RATE` and FIPS 202 domain byte `DOMAIN`.
/// Holds only the 200-byte state + byte offset (208 bytes total, no separate rate buffer).
#[derive(Clone)]
struct Sponge<const RATE: usize, const DOMAIN: u8> {
    state: [u64; 25],
    pos: usize,
}

impl<const RATE: usize, const DOMAIN: u8> Drop for Sponge<RATE, DOMAIN> {
    fn drop(&mut self) {
        for lane in self.state.iter_mut() {
            *lane = 0;
        }
        self.pos = 0;
        core::hint::black_box(&mut self.state);
    }
}

impl<const RATE: usize, const DOMAIN: u8> Sponge<RATE, DOMAIN> {
    const fn new() -> Self {
        Self {
            state: [0u64; 25],
            pos: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        // Complete a partial block if we are mid-lane or mid-block.
        while !input.is_empty() && (self.pos != 0 || input.len() < RATE) {
            let take = core::cmp::min(RATE - self.pos, input.len());
            // Fast path for aligned 8-byte words when `self.pos` is 8-byte aligned.
            if self.pos.is_multiple_of(8) {
                let (chunks, rem) = input[..take].as_chunks::<8>();
                let mut lane = self.pos / 8;
                for c in chunks {
                    self.state[lane] ^= u64::from_le_bytes(*c);
                    lane += 1;
                }
                self.pos = lane * 8;
                for &b in rem {
                    xor_byte(&mut self.state, self.pos, b);
                    self.pos += 1;
                }
            } else {
                for &b in &input[..take] {
                    xor_byte(&mut self.state, self.pos, b);
                    self.pos += 1;
                }
            }
            input = &input[take..];
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }

        // Whole blocks directly into lanes.
        let rate_lanes = RATE / 8;
        while input.len() >= RATE {
            let (block, rest) = input.split_at(RATE);
            for (lane, chunk) in self.state[..rate_lanes]
                .iter_mut()
                .zip(block.as_chunks::<8>().0)
            {
                *lane ^= u64::from_le_bytes(*chunk);
            }
            keccak_f1600(&mut self.state);
            input = rest;
        }

        // Trailing bytes (< RATE), starting at pos == 0.
        if !input.is_empty() {
            let (chunks, rem) = input.as_chunks::<8>();
            for (lane, c) in self.state.iter_mut().zip(chunks) {
                *lane ^= u64::from_le_bytes(*c);
            }
            self.pos = chunks.len() * 8;
            for &b in rem {
                xor_byte(&mut self.state, self.pos, b);
                self.pos += 1;
            }
        }
    }

    /// Applies pad10*1 with domain separation byte `DOMAIN`, permutes, and resets `pos` to 0
    /// for squeezing.
    fn pad_and_permute(&mut self) {
        xor_byte(&mut self.state, self.pos, DOMAIN);
        xor_byte(&mut self.state, RATE - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    /// Squeezes `out.len()` bytes from the padded sponge, permuting whenever a rate block is spent.
    fn squeeze(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            let take = core::cmp::min(RATE - self.pos, out.len());
            if self.pos.is_multiple_of(8) {
                let (chunks, rem) = out[..take].as_chunks_mut::<8>();
                let mut lane = self.pos / 8;
                for c in chunks {
                    *c = self.state[lane].to_le_bytes();
                    lane += 1;
                }
                self.pos = lane * 8;
                for b in rem {
                    *b = read_byte(&self.state, self.pos);
                    self.pos += 1;
                }
            } else {
                for b in &mut out[..take] {
                    *b = read_byte(&self.state, self.pos);
                    self.pos += 1;
                }
            }
            out = &mut out[take..];
        }
    }
}

/// SHA3-256 hasher (FIPS 202, 32-byte digest).
#[derive(Clone)]
pub struct Sha3_256(Sponge<136, 0x06>);

impl fmt::Debug for Sha3_256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sha3_256").finish_non_exhaustive()
    }
}

impl Default for Sha3_256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha3_256 {
    /// Starts with an empty message.
    pub const fn new() -> Self {
        Self(Sponge::new())
    }

    /// Appends the next chunk of the message.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Consumes the state and returns the digest of all chunks supplied so far.
    pub fn finalize(mut self) -> [u8; 32] {
        self.0.pad_and_permute();
        let mut out = [0u8; 32];
        self.0.squeeze(&mut out);
        out
    }

    /// Hashes a complete message in one call.
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// SHA3-512 hasher (FIPS 202, 64-byte digest).
#[derive(Clone)]
pub struct Sha3_512(Sponge<72, 0x06>);

impl fmt::Debug for Sha3_512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sha3_512").finish_non_exhaustive()
    }
}

impl Default for Sha3_512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha3_512 {
    /// Starts with an empty message.
    pub const fn new() -> Self {
        Self(Sponge::new())
    }

    /// Appends the next chunk of the message.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Consumes the state and returns the digest of all chunks supplied so far.
    pub fn finalize(mut self) -> [u8; 64] {
        self.0.pad_and_permute();
        let mut out = [0u8; 64];
        self.0.squeeze(&mut out);
        out
    }

    /// Hashes a complete message in one call.
    pub fn digest(data: &[u8]) -> [u8; 64] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// SHAKE128 extendable-output function (FIPS 202, rate 168 bytes).
#[derive(Clone)]
pub struct Shake128(Sponge<168, 0x1f>);

impl fmt::Debug for Shake128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shake128").finish_non_exhaustive()
    }
}

impl Default for Shake128 {
    fn default() -> Self {
        Self::new()
    }
}

/// Squeezing reader for [`Shake128`].
#[derive(Clone)]
pub struct Shake128Reader(Sponge<168, 0x1f>);

impl fmt::Debug for Shake128Reader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shake128Reader").finish_non_exhaustive()
    }
}

impl Shake128 {
    /// Starts with an empty message.
    pub const fn new() -> Self {
        Self(Sponge::new())
    }

    /// Appends the next chunk of the message.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Ends the input and returns a reader positioned at the first output byte.
    pub fn finalize_xof(mut self) -> Shake128Reader {
        self.0.pad_and_permute();
        Shake128Reader(self.0)
    }

    /// Fills `out` with the first `out.len()` bytes of output for `data`.
    pub fn xof(data: &[u8], out: &mut [u8]) {
        let mut s = Self::new();
        s.update(data);
        s.finalize_xof().read(out);
    }
}

impl Shake128Reader {
    /// Fills `out` with the next bytes of output and advances the reader.
    pub fn read(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

/// SHAKE256 extendable-output function (FIPS 202, rate 136 bytes).
#[derive(Clone)]
pub struct Shake256(Sponge<136, 0x1f>);

impl fmt::Debug for Shake256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shake256").finish_non_exhaustive()
    }
}

impl Default for Shake256 {
    fn default() -> Self {
        Self::new()
    }
}

/// Squeezing reader for [`Shake256`].
#[derive(Clone)]
pub struct Shake256Reader(Sponge<136, 0x1f>);

impl fmt::Debug for Shake256Reader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shake256Reader").finish_non_exhaustive()
    }
}

impl Shake256 {
    /// Starts with an empty message.
    pub const fn new() -> Self {
        Self(Sponge::new())
    }

    /// Appends the next chunk of the message.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Ends the input and returns a reader positioned at the first output byte.
    pub fn finalize_xof(mut self) -> Shake256Reader {
        self.0.pad_and_permute();
        Shake256Reader(self.0)
    }

    /// Fills `out` with the first `out.len()` bytes of output for `data`.
    pub fn xof(data: &[u8], out: &mut [u8]) {
        let mut s = Self::new();
        s.update(data);
        s.finalize_xof().read(out);
    }
}

impl Shake256Reader {
    /// Fills `out` with the next bytes of output and advances the reader.
    pub fn read(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_digests() {
        // FIPS 202 official empty-string digests.
        assert_eq!(
            Sha3_256::digest(b""),
            [
                0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61,
                0xd6, 0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b,
                0x80, 0xf8, 0x43, 0x4a,
            ]
        );
        assert_eq!(
            Sha3_512::digest(b""),
            [
                0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5, 0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a,
                0x75, 0x6e, 0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59, 0xe0, 0xd1, 0xdc, 0xc1,
                0x47, 0x5c, 0x80, 0xa6, 0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c, 0x11, 0xe3,
                0xe9, 0x40, 0x2c, 0x3a, 0xc5, 0x58, 0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3,
                0x01, 0x75, 0x85, 0x86, 0x28, 0x1d, 0xcd, 0x26,
            ]
        );
        let mut s128 = [0u8; 32];
        Shake128::xof(b"", &mut s128);
        assert_eq!(
            s128,
            [
                0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05,
                0x85, 0x3e, 0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88, 0xeb, 0x1a, 0x6e, 0xac,
                0xfa, 0x66, 0xef, 0x26,
            ]
        );
        let mut s256 = [0u8; 32];
        Shake256::xof(b"", &mut s256);
        assert_eq!(
            s256,
            [
                0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e,
                0xeb, 0x24, 0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82, 0xb5, 0x0c, 0x27, 0x64,
                0x6e, 0xd5, 0x76, 0x2f,
            ]
        );
    }

    #[test]
    fn incremental_absorb_and_squeeze() {
        let msg: [u8; 500] = core::array::from_fn(|i| (i.wrapping_mul(37) ^ 0x5a) as u8);
        let expected = Sha3_256::digest(&msg);
        let mut h = Sha3_256::new();
        for chunk in msg.chunks(13) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), expected);

        let mut want = [0u8; 512];
        Shake128::xof(&msg, &mut want);
        let mut x = Shake128::new();
        for chunk in msg.chunks(19) {
            x.update(chunk);
        }
        let mut r = x.finalize_xof();
        let mut got = [0u8; 512];
        for chunk in got.chunks_mut(17) {
            r.read(chunk);
        }
        assert_eq!(got, want);
    }
}
