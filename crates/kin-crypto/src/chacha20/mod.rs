//! ChaCha20 stream cipher, as specified in RFC 8439 §2.1–§2.4.
//!
//! This is the IETF variant: a 256-bit key, a 96-bit nonce and a 32-bit block counter. Each
//! 64-byte keystream block is produced by the block function from the 16-word state
//!
//! ```text
//!   c c c c      c = the constant "expand 32-byte k"
//!   k k k k      k = key, as eight little-endian words
//!   k k k k
//!   b n n n      b = block counter, n = nonce, as three little-endian words
//! ```
//!
//! and encryption is plain XOR with the keystream, so the same operation decrypts.
//!
//! Everything here is additions, XORs and fixed rotations on 32-bit words (ARX): there are no
//! tables and no data-dependent branches, so it is constant time on any CPU, including the
//! Cortex-M0+.
//!
//! # Backends
//!
//! The portable scalar code below is always present and is all that 32-bit MCU builds contain.
//! On x86_64 (SSE2 always, AVX2 when available) and little-endian aarch64 (NEON) the `simd`
//! module computes 4 or 8 blocks at once for runs of whole blocks; leftovers and partial blocks
//! still use the scalar code. The SIMD code is the only `unsafe` in this crate (unaligned vector
//! loads and stores, and calling AVX2 code after runtime detection), and is tested against the
//! scalar code. Both evaluate exactly the same ARX operations, so SIMD is constant time too.
//!
//! The 32-bit counter limits one (key, nonce) pair to 2^32 blocks = 256 GiB of keystream. Using
//! more would wrap the counter and repeat keystream, which is catastrophic for a stream cipher,
//! so [`ChaCha20::apply_keystream`] panics instead of wrapping.

use core::fmt;

#[cfg(any(
    target_arch = "x86_64",
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )
))]
mod simd;

/// Whether this build has a SIMD backend (must match the `cfg` on `mod simd`).
const HAS_SIMD: bool = cfg!(any(
    target_arch = "x86_64",
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )
));

/// Without SIMD: nothing is done by the vector code.
#[cfg(not(any(
    target_arch = "x86_64",
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )
)))]
mod simd {
    pub(super) fn xor_blocks(_: &[u32; 16], _: &mut [[u8; 64]]) -> usize {
        0
    }
    pub(super) fn xor_blocks4(_: &[u32; 16], _: &mut [[u8; 64]; super::BUF_BLOCKS]) {
        unreachable!()
    }
}

/// "expand 32-byte k" as four little-endian words (RFC 8439 §2.3).
const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Length of one keystream block in bytes.
const BLOCK_LEN: usize = 64;

/// Blocks of keystream buffered between calls: 4 with SIMD (one SIMD call fills them all, so
/// short messages and tails are not left to the slower scalar code), else 1.
const BUF_BLOCKS: usize = if HAS_SIMD { 4 } else { 1 };

/// A ChaCha20 keystream generator for one (key, nonce) pair.
///
/// [`apply_keystream`](Self::apply_keystream) may be called any number of times with buffers of
/// any length; the output is the same as one call over the concatenation. Unused keystream is
/// kept for the next call.
///
/// The key material and buffered keystream are wiped when the value is dropped. `Debug` prints
/// nothing secret.
pub struct ChaCha20 {
    /// The input state of the *next* block to generate (constants, key, counter, nonce).
    state: [u32; 16],
    /// Buffered keystream. Bytes `pos..len` (of the flattened array) have not been used yet.
    block: [[u8; BLOCK_LEN]; BUF_BLOCKS],
    /// How many bytes of `block` are used up.
    pos: usize,
    /// How many bytes of `block` are valid keystream.
    len: usize,
    /// Set once the block for counter `u32::MAX` has been generated: the next block would reuse
    /// counter 0, i.e. repeat keystream.
    exhausted: bool,
}

impl fmt::Debug for ChaCha20 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChaCha20").finish_non_exhaustive()
    }
}

impl Drop for ChaCha20 {
    fn drop(&mut self) {
        for w in self.state.iter_mut() {
            *w = 0;
        }
        core::hint::black_box(&mut self.state);
        crate::util::zeroize(self.block.as_flattened_mut());
    }
}

/// The ChaCha quarter round (RFC 8439 §2.1) applied to words `a`, `b`, `c`, `d` of `x`.
#[inline(always)]
fn quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

/// The ChaCha20 block function (RFC 8439 §2.3): 20 rounds, then add the input state.
#[inline]
fn block_words(input: &[u32; 16]) -> [u32; 16] {
    let mut x = *input;
    for _ in 0..10 {
        // Column round.
        quarter_round(&mut x, 0, 4, 8, 12);
        quarter_round(&mut x, 1, 5, 9, 13);
        quarter_round(&mut x, 2, 6, 10, 14);
        quarter_round(&mut x, 3, 7, 11, 15);
        // Diagonal round.
        quarter_round(&mut x, 0, 5, 10, 15);
        quarter_round(&mut x, 1, 6, 11, 12);
        quarter_round(&mut x, 2, 7, 8, 13);
        quarter_round(&mut x, 3, 4, 9, 14);
    }
    for (o, i) in x.iter_mut().zip(input) {
        *o = o.wrapping_add(*i);
    }
    x
}

impl ChaCha20 {
    /// Sets up the cipher. `counter` is the block counter of the first keystream block: RFC 8439
    /// AEAD uses 0 for the Poly1305 key and starts encryption at 1.
    pub fn new(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> Self {
        let mut state = [0u32; 16];
        state[..4].copy_from_slice(&SIGMA);
        for (w, chunk) in state[4..12].iter_mut().zip(key.as_chunks::<4>().0) {
            *w = u32::from_le_bytes(*chunk);
        }
        state[12] = counter;
        for (w, chunk) in state[13..16].iter_mut().zip(nonce.as_chunks::<4>().0) {
            *w = u32::from_le_bytes(*chunk);
        }
        ChaCha20 {
            state,
            block: [[0; BLOCK_LEN]; BUF_BLOCKS],
            pos: 0,
            len: 0,
            exhausted: false,
        }
    }

    /// Number of blocks the counter can still produce. Public data (depends only on lengths), so
    /// branching on it is fine.
    fn blocks_left(&self) -> u64 {
        if self.exhausted {
            0
        } else {
            (1u64 << 32) - u64::from(self.state[12])
        }
    }

    /// Marks `n ≤ blocks_left()` blocks as used. After the block for counter `u32::MAX` the
    /// cipher is exhausted.
    fn advance(&mut self, n: u64) {
        let c = u64::from(self.state[12]) + n;
        if c == 1 << 32 {
            self.exhausted = true;
        } else {
            self.state[12] = c as u32;
        }
    }

    /// Panics if no keystream is left.
    fn check_not_exhausted(&self) {
        assert!(
            !self.exhausted,
            "ChaCha20 block counter exhausted: keystream would repeat"
        );
    }

    /// Returns the keystream words for the current counter and advances the counter.
    ///
    /// # Panics
    /// If the 32-bit block counter is used up (more than 256 GiB from one key and nonce).
    fn next_block_words(&mut self) -> [u32; 16] {
        self.check_not_exhausted();
        let out = block_words(&self.state);
        self.advance(1);
        out
    }

    /// Refills the keystream buffer (which must be used up): `BUF_BLOCKS` blocks in one SIMD call,
    /// or one block with the scalar code. Never buffers blocks past the counter limit.
    fn refill(&mut self, use_simd: bool) {
        if HAS_SIMD && use_simd {
            self.check_not_exhausted();
            // Lanes beyond the counter limit compute (wrapped-counter) garbage that is never
            // marked valid, so it is never used.
            self.block = [[0; BLOCK_LEN]; BUF_BLOCKS];
            simd::xor_blocks4(&self.state, &mut self.block);
            let n = core::cmp::min(BUF_BLOCKS as u64, self.blocks_left());
            self.advance(n);
            self.len = n as usize * BLOCK_LEN;
        } else {
            let ks = self.next_block_words();
            for (bytes, w) in self.block[0]
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(ks.iter())
            {
                *bytes = w.to_le_bytes();
            }
            self.len = BLOCK_LEN;
        }
        self.pos = 0;
    }

    /// XORs the keystream into `buf` (encrypts or decrypts it in place).
    ///
    /// Consecutive calls continue the keystream where the previous call stopped.
    ///
    /// # Panics
    /// If the total keystream used would exceed 2^32 blocks minus the starting counter.
    pub fn apply_keystream(&mut self, buf: &mut [u8]) {
        self.apply_keystream_with(buf, true);
    }

    /// [`apply_keystream`](Self::apply_keystream), optionally forcing the portable scalar code
    /// (for differential tests). Without a SIMD backend `use_simd` is ignored.
    pub(crate) fn apply_keystream_with(&mut self, mut buf: &mut [u8], use_simd: bool) {
        loop {
            // 1. Use up buffered keystream.
            let n = core::cmp::min(self.len - self.pos, buf.len());
            let (head, rest) = buf.split_at_mut(n);
            let ks = &self.block.as_flattened()[self.pos..self.pos + n];
            for (b, k) in head.iter_mut().zip(ks) {
                *b ^= k;
            }
            self.pos += n;
            buf = rest;
            if buf.is_empty() {
                return;
            }

            // 2. The buffer is empty. Whole blocks: XOR directly without buffering. SIMD takes
            //    as many as it can in groups of 4 or 8 (only blocks the counter can still
            //    serve, so its lane counters never wrap); without SIMD, the scalar code takes
            //    them all.
            let (blocks, _) = buf.as_chunks_mut::<BLOCK_LEN>();
            let done = if HAS_SIMD && use_simd {
                let n = core::cmp::min(blocks.len() as u64, self.blocks_left()) as usize;
                let done = simd::xor_blocks(&self.state, &mut blocks[..n]);
                self.advance(done as u64);
                done
            } else {
                for block in blocks.iter_mut() {
                    let ks = self.next_block_words();
                    for (bytes, w) in block.as_chunks_mut::<4>().0.iter_mut().zip(ks.iter()) {
                        *bytes = (u32::from_le_bytes(*bytes) ^ w).to_le_bytes();
                    }
                }
                blocks.len()
            };
            buf = &mut buf[done * BLOCK_LEN..];
            if buf.is_empty() {
                return;
            }

            // 3. Leftover blocks and a partial tail: refill the buffer and go round again.
            self.refill(use_simd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8439 §2.1.1.
    #[test]
    fn quarter_round_vector() {
        let mut x = [0u32; 16];
        x[0] = 0x11111111;
        x[1] = 0x01020304;
        x[2] = 0x9b8d6f43;
        x[3] = 0x01234567;
        quarter_round(&mut x, 0, 1, 2, 3);
        assert_eq!(&x[..4], &[0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb]);
    }

    /// RFC 8439 §2.2.1: the quarter round on indices (2, 7, 8, 13) of a full state.
    #[test]
    fn quarter_round_on_state() {
        let mut x = [
            0x879531e0, 0xc5ecf37d, 0x516461b1, 0xc9a62f8a, 0x44c20ef3, 0x3390af7f, 0xd9fc690b,
            0x2a5f714c, 0x53372767, 0xb00a5631, 0x974c541a, 0x359e9963, 0x5c971061, 0x3d631689,
            0x2098d9d6, 0x91dbd320,
        ];
        quarter_round(&mut x, 2, 7, 8, 13);
        assert_eq!(
            x,
            [
                0x879531e0, 0xc5ecf37d, 0xbdb886dc, 0xc9a62f8a, 0x44c20ef3, 0x3390af7f, 0xd9fc690b,
                0xcfacafd2, 0xe46bea80, 0xb00a5631, 0x974c541a, 0x359e9963, 0x5c971061, 0xccc07c79,
                0x2098d9d6, 0x91dbd320,
            ]
        );
    }

    #[test]
    #[should_panic(expected = "exhausted")]
    fn counter_wrap_panics() {
        let mut c = ChaCha20::new(&[0; 32], &[0; 12], u32::MAX);
        let mut buf = [0u8; 65];
        c.apply_keystream(&mut buf);
    }

    #[test]
    fn last_counter_block_is_usable() {
        let mut c = ChaCha20::new(&[0; 32], &[0; 12], u32::MAX);
        let mut buf = [0u8; 64];
        c.apply_keystream(&mut buf);
        c.apply_keystream(&mut []);
    }

    /// Differential test: the SIMD path (whatever this build dispatches to) must produce the
    /// same output as the scalar path for every length 0..=1100, with the input fed in odd-sized
    /// chunks, from random keys, nonces and counters (some close to the counter limit).
    #[test]
    fn simd_matches_scalar() {
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0
            }
        }
        const SPLITS: [usize; 9] = [1, 3, 7, 13, 63, 65, 129, 257, 511];
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let mut data = [0u8; 1100];
        for len in 0..=1100usize {
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            key.iter_mut().for_each(|b| *b = rng.next() as u8);
            nonce.iter_mut().for_each(|b| *b = rng.next() as u8);
            data.iter_mut().for_each(|b| *b = rng.next() as u8);
            // Leave room for len bytes (+1 block for the split-induced partial blocks).
            let blocks = (len as u32).div_ceil(64) + 1;
            let counter = match len % 3 {
                0 => u32::MAX - blocks + 1, // ends exactly at the last counter
                _ => (rng.next() as u32) % (u32::MAX - blocks),
            };

            let mut want = data;
            ChaCha20::new(&key, &nonce, counter).apply_keystream_with(&mut want[..len], false);

            // One call.
            let mut got = data;
            ChaCha20::new(&key, &nonce, counter).apply_keystream_with(&mut got[..len], true);
            assert_eq!(got[..len], want[..len], "len {len}, one call");

            // Odd chunk splits, SIMD and scalar interleaved through the same cipher state.
            let mut got = data;
            let mut c = ChaCha20::new(&key, &nonce, counter);
            let (mut pos, mut i) = (0, len);
            while pos < len {
                let n = core::cmp::min(SPLITS[i % SPLITS.len()], len - pos);
                c.apply_keystream_with(&mut got[pos..pos + n], i % 4 != 0);
                pos += n;
                i += 1;
            }
            assert_eq!(got[..len], want[..len], "len {len}, split");
        }
    }

    /// The SIMD path must stop exactly at the counter limit, like the scalar one.
    #[test]
    fn simd_respects_counter_limit() {
        let mut c = ChaCha20::new(&[1; 32], &[2; 12], u32::MAX - 15);
        let mut buf = [0u8; 16 * 64];
        c.apply_keystream(&mut buf);
        let mut want = [0u8; 16 * 64];
        ChaCha20::new(&[1; 32], &[2; 12], u32::MAX - 15).apply_keystream_with(&mut want, false);
        assert_eq!(buf, want);
        assert!(c.exhausted);
        let r = std::panic::catch_unwind(move || c.apply_keystream(&mut [0u8; 1]));
        assert!(r.is_err());
    }
}
