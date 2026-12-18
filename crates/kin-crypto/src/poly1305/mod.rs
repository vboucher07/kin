//! Poly1305 one-time authenticator, as specified in RFC 8439 §2.5.
//!
//! # The math
//!
//! The 32-byte key is split into `r` (first 16 bytes, "clamped" by clearing 22 fixed bits) and
//! `s` (last 16 bytes). The message is cut into 16-byte blocks; each block is read as a
//! little-endian number with one extra `1` bit appended just above its last byte (bit 128 for a
//! full block), and the accumulator is updated as
//!
//! ```text
//!   h = (h + block) * r   mod p,      p = 2^130 - 5
//! ```
//!
//! The tag is `(h mod p) + s mod 2^128`, little-endian.
//!
//! # Backends
//!
//! The arithmetic lives in one of two interchangeable cores, chosen by `cfg`:
//!
//! * `r26` — five 26-bit limbs, 32×32→64 products. For 32-bit MCUs (Cortex-M0+ has no 64-bit
//!   multiply result); used whenever `target_pointer_width` is not 64.
//! * `r44` — 44/44/42-bit limbs, 64×64→128 products, four blocks per step with precomputed
//!   powers of `r`. Used on 64-bit targets.
//!
//! Both are safe code. On 64-bit hosts the 32-bit core is also compiled for tests, and a
//! differential test checks that both produce the same tags. This module only does buffering.
//!
//! # Constant time
//!
//! No branch, loop bound or index depends on the key or message contents, only on lengths. The
//! final "subtract p if h ≥ p" is a mask select, not a branch.
//!
//! A Poly1305 key must only ever be used for one message. Inside the AEAD this is guaranteed by
//! deriving it from ChaCha20 with a fresh nonce.

use core::fmt;

#[cfg(any(test, not(target_pointer_width = "64")))]
mod r26;
#[cfg(target_pointer_width = "64")]
mod r44;

#[cfg(not(target_pointer_width = "64"))]
use r26::Core;
#[cfg(target_pointer_width = "64")]
use r44::Core;

#[cfg(any(test, not(target_pointer_width = "64")))]
#[inline(always)]
fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Poly1305 MAC state. Feed data with [`update`](Self::update) (any chunking gives the same
/// result), then call [`finalize`](Self::finalize) for the tag.
///
/// Key material and state are wiped on drop. `Debug` prints nothing secret.
pub struct Poly1305 {
    core: Core,
    /// Bytes of an incomplete block, waiting for more input.
    buf: [u8; 16],
    /// Number of valid bytes in `buf` (always < 16 between calls).
    buf_len: usize,
}

impl fmt::Debug for Poly1305 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Poly1305").finish_non_exhaustive()
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        // `core` wipes itself.
        crate::util::zeroize(&mut self.buf);
    }
}

impl Poly1305 {
    /// Sets up the MAC with a 32-byte one-time key `r || s`.
    pub fn new(key: &[u8; 32]) -> Self {
        Poly1305 {
            core: Core::new(key),
            buf: [0; 16],
            buf_len: 0,
        }
    }

    /// Absorbs `data`. Can be called any number of times with any lengths.
    pub fn update(&mut self, mut data: &[u8]) {
        // Top up a pending partial block first.
        if self.buf_len > 0 {
            let n = core::cmp::min(16 - self.buf_len, data.len());
            self.buf[self.buf_len..self.buf_len + n].copy_from_slice(&data[..n]);
            self.buf_len += n;
            data = &data[n..];
            if self.buf_len < 16 {
                return;
            }
            self.core.blocks(core::slice::from_ref(&self.buf));
            self.buf_len = 0;
        }
        let (blocks, rest) = data.as_chunks::<16>();
        self.core.blocks(blocks);
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    /// Finishes the computation and returns the 16-byte tag.
    pub fn finalize(mut self) -> [u8; 16] {
        // A final partial block gets its `1` bit as an explicit 0x01 byte right after the data,
        // then zero padding, and no implicit 2^128 bit.
        if self.buf_len > 0 {
            let mut b = [0u8; 16];
            b[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            b[self.buf_len] = 1;
            self.core.last_block(&b);
            crate::util::zeroize(&mut b);
        }
        self.core.finalize()
    }
}

/// Differential test: the 64-bit core must give the same tags as the 32-bit one.
#[cfg(all(test, target_pointer_width = "64"))]
mod differential {
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        /// Bytes biased toward 0x00 and 0xff, which stress carries hardest.
        fn byte(&mut self) -> u8 {
            match self.next() % 4 {
                0 => 0xff,
                1 => 0x00,
                _ => self.next() as u8,
            }
        }
    }

    fn tag<C>(
        key: &[u8; 32],
        msg: &[u8],
        new: fn(&[u8; 32]) -> C,
        blocks: fn(&mut C, &[[u8; 16]]),
        last: fn(&mut C, &[u8; 16]),
        fin: fn(&C) -> [u8; 16],
    ) -> [u8; 16] {
        let mut c = new(key);
        let (full, rest) = msg.as_chunks::<16>();
        // Feed in uneven runs of blocks to hit both the 4-way and the single-block paths.
        let mut i = 0;
        let mut step = 1;
        while i < full.len() {
            let n = core::cmp::min(step, full.len() - i);
            blocks(&mut c, &full[i..i + n]);
            i += n;
            step = step % 9 + 1;
        }
        if !rest.is_empty() {
            let mut b = [0u8; 16];
            b[..rest.len()].copy_from_slice(rest);
            b[rest.len()] = 1;
            last(&mut c, &b);
        }
        fin(&c)
    }

    #[test]
    fn cores_agree() {
        use super::{r26, r44};
        let mut rng = Rng(0xfeed_f00d_1234_5678);
        let mut msg = [0u8; 1100];
        for len in 0..=1100 {
            let mut key = [0u8; 32];
            key.iter_mut().for_each(|b| *b = rng.byte());
            if len % 7 == 0 {
                key[..16].fill(0xff); // largest r after clamping
            }
            if len % 11 == 0 {
                msg[..len].fill(0xff);
            } else {
                msg[..len].iter_mut().for_each(|b| *b = rng.byte());
            }
            let m = &msg[..len];
            let a = tag(
                &key,
                m,
                r26::Core::new,
                r26::Core::blocks,
                r26::Core::last_block,
                r26::Core::finalize,
            );
            let b = tag(
                &key,
                m,
                r44::Core::new,
                r44::Core::blocks,
                r44::Core::last_block,
                r44::Core::finalize,
            );
            assert_eq!(a, b, "len {len}");
        }
    }
}
