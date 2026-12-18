//! BLAKE2s (RFC 7693), unkeyed and keyed, with any digest length from 1 to 32 bytes.
//!
//! BLAKE2s works on 32-bit words only (add, xor, rotate), so it runs well on Cortex-M0+, which
//! has no 64-bit arithmetic. It is the hash of the retirust suite: addresses, the Noise
//! handshake hash and, through [`crate::kdf`], every derived key.
//!
//! # How it works (RFC 7693 §3)
//!
//! The state is eight 32-bit words `h`, started from the SHA-256 IV with a *parameter block*
//! xored into `h[0]` (digest length, key length, fanout = depth = 1; see [`Blake2s::init`]).
//! Input is cut into 64-byte blocks. Each block is mixed into `h` by the compression
//! function [`compress`], together with:
//! - `t`, a 64-bit counter of input bytes processed *so far, including this block*, and
//! - a "last block" flag that inverts `v[14]`.
//!
//! Because the final block must be compressed with the flag set, and we cannot know a block is
//! last until `finalize` is called, [`Blake2s::update`] always keeps the most recent block
//! (full or partial) in the buffer and only compresses it once more data arrives. An empty
//! message is one all-zero "last" block with `t = 0`.
//!
//! Keyed mode (a MAC, RFC 7693 §3.3) pads the key with zeros to a full block and processes it
//! as the first block of input. The key length also goes into the parameter block.
//!
//! # Side channels
//!
//! All operations are additions, xors and fixed rotations. The only table, `SIGMA`, is
//! indexed by the round number, never by data. Branches depend only on lengths, which are
//! public.

/// Size of one BLAKE2s input block in bytes.
pub const BLOCK_LEN: usize = 64;
/// Largest (and default) digest length in bytes.
pub const OUT_LEN: usize = 32;
/// Largest key length in bytes.
pub const KEY_LEN: usize = 32;

/// Initialisation vector: the first 32 bits of the fractional parts of the square roots of the
/// first eight primes (same as SHA-256's initial hash value). RFC 7693 §2.6.
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Message word permutations, one row per round (RFC 7693 §2.7). BLAKE2s has 10 rounds, so
/// all ten rows are used once.
const SIGMA: [[u8; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// The mixing function G (RFC 7693 §3.1) with BLAKE2s's rotation distances 16, 12, 8, 7.
/// Mixes two message words `x`, `y` into four state words.
#[inline(always)]
fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// The compression function F (RFC 7693 §3.2).
///
/// `t` is the total number of input bytes up to and including this block; `last` marks the
/// final block. The 16-word working vector is the current state followed by the IV, with the
/// counter xored into words 12-13 and the final-block flag into word 14. After 10 rounds the
/// two halves of the working vector are folded back into `h`.
fn compress(h: &mut [u32; 8], block: &[u8; BLOCK_LEN], t: u64, last: bool) {
    let mut m = [0u32; 16];
    for (word, bytes) in m.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }

    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        // `last` depends only on the message length (public), not on its content.
        v[14] = !v[14];
    }

    for s in &SIGMA {
        // Columns...
        g(&mut v, 0, 4, 8, 12, m[s[0] as usize], m[s[1] as usize]);
        g(&mut v, 1, 5, 9, 13, m[s[2] as usize], m[s[3] as usize]);
        g(&mut v, 2, 6, 10, 14, m[s[4] as usize], m[s[5] as usize]);
        g(&mut v, 3, 7, 11, 15, m[s[6] as usize], m[s[7] as usize]);
        // ...then diagonals.
        g(&mut v, 0, 5, 10, 15, m[s[8] as usize], m[s[9] as usize]);
        g(&mut v, 1, 6, 11, 12, m[s[10] as usize], m[s[11] as usize]);
        g(&mut v, 2, 7, 8, 13, m[s[12] as usize], m[s[13] as usize]);
        g(&mut v, 3, 4, 9, 14, m[s[14] as usize], m[s[15] as usize]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Overwrites a word array with zeros in a way the optimiser should not remove.
fn zeroize_words(words: &mut [u32]) {
    for w in words.iter_mut() {
        *w = 0;
    }
    core::hint::black_box(words);
}

/// Streaming BLAKE2s hasher (unkeyed or keyed).
///
/// ```
/// use kin_crypto::blake2s::Blake2s;
/// let mut h = Blake2s::new(32);
/// h.update(b"ab");
/// h.update(b"c");
/// let mut out = [0u8; 32];
/// h.finalize(&mut out);
/// assert_eq!(out, kin_crypto::blake2s::blake2s(b"abc"));
/// ```
///
/// The state (which, in keyed mode, is derived from the key) is wiped on drop.
#[derive(Clone)]
pub struct Blake2s {
    /// Chaining value.
    h: [u32; 8],
    /// Bytes compressed so far (does not include the bytes still in `buf`).
    t: u64,
    /// Pending input. Holds up to one full block, which is kept until we know whether it is
    /// the last one.
    buf: [u8; BLOCK_LEN],
    /// Number of valid bytes in `buf` (0..=64).
    buf_len: usize,
    /// Digest length in bytes (1..=32).
    out_len: usize,
}

impl core::fmt::Debug for Blake2s {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print the state: in keyed mode it is a function of the secret key.
        f.debug_struct("Blake2s")
            .field("out_len", &self.out_len)
            .finish_non_exhaustive()
    }
}

impl Blake2s {
    /// Starts an unkeyed hash producing `out_len` bytes.
    ///
    /// # Panics
    /// If `out_len` is not in `1..=32`.
    pub fn new(out_len: usize) -> Self {
        Self::init(0, out_len)
    }

    /// Starts a keyed hash (a MAC) producing `out_len` bytes.
    ///
    /// # Panics
    /// If `key` is not 1 to 32 bytes long, or `out_len` is not in `1..=32`.
    pub fn new_keyed(key: &[u8], out_len: usize) -> Self {
        assert!(
            (1..=KEY_LEN).contains(&key.len()),
            "BLAKE2s key must be 1..=32 bytes"
        );
        let mut s = Self::init(key.len(), out_len);
        // The key, zero-padded to a full block, is the first block of input. It stays in the
        // buffer like any other block, so a keyed hash of an empty message compresses exactly
        // this one block as the last block (RFC 7693 §3.3).
        s.buf[..key.len()].copy_from_slice(key);
        s.buf_len = BLOCK_LEN;
        s
    }

    /// Sets up the state from the parameter block (RFC 7693 §2.5).
    ///
    /// Only the first parameter word is non-zero for sequential hashing:
    /// byte 0 = digest length, byte 1 = key length, byte 2 = fanout (1), byte 3 = depth (1).
    /// Salt and personalisation are not used (all zero), so the other seven words are the IV.
    fn init(key_len: usize, out_len: usize) -> Self {
        assert!(
            (1..=OUT_LEN).contains(&out_len),
            "BLAKE2s output length must be 1..=32 bytes"
        );
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ ((key_len as u32) << 8) ^ (out_len as u32);
        Self {
            h,
            t: 0,
            buf: [0; BLOCK_LEN],
            buf_len: 0,
            out_len,
        }
    }

    /// Absorbs more input. Can be called any number of times.
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            // The buffered block is not the last one, since more data follows: compress it.
            if self.buf_len == BLOCK_LEN {
                self.t = self.t.wrapping_add(BLOCK_LEN as u64);
                compress(&mut self.h, &self.buf, self.t, false);
                self.buf_len = 0;
            }
            // Fast path: with an empty buffer, compress whole blocks straight from `data`, but
            // always leave at least one byte behind so the true last block goes to `finalize`.
            if self.buf_len == 0 {
                while data.len() > BLOCK_LEN {
                    let (block, rest) = data.split_at(BLOCK_LEN);
                    self.t = self.t.wrapping_add(BLOCK_LEN as u64);
                    compress(&mut self.h, block.try_into().unwrap(), self.t, false);
                    data = rest;
                }
            }
            let take = (BLOCK_LEN - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
        }
    }

    /// Finishes the hash and writes the digest to `out`.
    ///
    /// # Panics
    /// If `out.len()` differs from the `out_len` given at construction.
    pub fn finalize(mut self, out: &mut [u8]) {
        assert_eq!(
            out.len(),
            self.out_len,
            "output buffer length must equal out_len"
        );
        // The last block counts only its real bytes and is zero-padded (RFC 7693 §3.3).
        self.t = self.t.wrapping_add(self.buf_len as u64);
        self.buf[self.buf_len..].fill(0);
        compress(&mut self.h, &self.buf, self.t, true);

        // The digest is the first `out_len` bytes of the little-endian state.
        let mut full = [0u8; OUT_LEN];
        for (bytes, word) in full.as_chunks_mut::<4>().0.iter_mut().zip(self.h.iter()) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        out.copy_from_slice(&full[..self.out_len]);
        crate::util::zeroize(&mut full);
        // `self` is dropped here, which wipes `h` and `buf`.
    }
}

impl Drop for Blake2s {
    fn drop(&mut self) {
        zeroize_words(&mut self.h);
        crate::util::zeroize(&mut self.buf);
    }
}

/// One-shot unkeyed BLAKE2s-256.
pub fn blake2s(data: &[u8]) -> [u8; OUT_LEN] {
    let mut h = Blake2s::new(OUT_LEN);
    h.update(data);
    let mut out = [0u8; OUT_LEN];
    h.finalize(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7693_appendix_b_abc() {
        let expected = [
            0x50, 0x8C, 0x5E, 0x8C, 0x32, 0x7C, 0x14, 0xE2, 0xE1, 0xA7, 0x2B, 0xA3, 0x4E, 0xEB,
            0x45, 0x2F, 0x37, 0x45, 0x8B, 0x20, 0x9E, 0xD6, 0x3A, 0x29, 0x4D, 0x99, 0x9B, 0x4C,
            0x86, 0x67, 0x59, 0x82,
        ];
        assert_eq!(blake2s(b"abc"), expected);
    }

    #[test]
    fn debug_hides_state() {
        use core::fmt::Write;
        // Formats into a fixed buffer, since the crate is `no_std` without alloc.
        struct Buf([u8; 128], usize);
        impl Write for Buf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let end = self.1 + s.len();
                let dst = self.0.get_mut(self.1..end).ok_or(core::fmt::Error)?;
                dst.copy_from_slice(s.as_bytes());
                self.1 = end;
                Ok(())
            }
        }
        let h = Blake2s::new_keyed(&[0xAB; 32], 32);
        let mut b = Buf([0; 128], 0);
        write!(b, "{h:?}").unwrap();
        assert_eq!(
            core::str::from_utf8(&b.0[..b.1]).unwrap(),
            "Blake2s { out_len: 32, .. }"
        );
    }
}
