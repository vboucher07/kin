//! SHA-512 (FIPS 180-4). Used only inside Ed25519 (RFC 8032), which hashes keys, nonces and
//! messages with it.
//!
//! # How it works (FIPS 180-4 §5–6.4)
//!
//! The message is padded with a `1` bit, zeros, and its length in bits as a 128-bit big-endian
//! number, so the padded length is a multiple of the 128-byte block. Each block is expanded
//! into an 80-word message schedule and mixed into eight 64-bit state words over 80 rounds.
//! Unlike BLAKE2s, nothing special happens to the last block, so full blocks are compressed as
//! soon as they are complete.
//!
//! To keep stack use small on microcontrollers, the message schedule is kept as a rolling
//! window of 16 words instead of all 80 (each `W[t]` only needs `W[t-2]`, `W[t-7]`,
//! `W[t-15]` and `W[t-16]`).
//!
//! # Side channels
//!
//! Only 64-bit add, xor, and, not, shifts and fixed rotations; the round constant table is
//! indexed by round number. On 32-bit targets the compiler splits these into pairs of 32-bit
//! operations, which are also constant-time (no 64-bit multiply or divide is used).

/// Size of one SHA-512 input block in bytes.
pub const BLOCK_LEN: usize = 128;
/// Digest length in bytes.
pub const OUT_LEN: usize = 64;

/// Round constants: the first 64 bits of the fractional parts of the cube roots of the first
/// 80 primes (FIPS 180-4 §4.2.3).
#[rustfmt::skip]
const K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

/// Initial hash value: the first 64 bits of the fractional parts of the square roots of the
/// first eight primes (FIPS 180-4 §5.3.5).
#[rustfmt::skip]
const H0: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

/// Processes one 128-byte block (FIPS 180-4 §6.4.2).
fn compress(state: &mut [u64; 8], block: &[u8; BLOCK_LEN]) {
    // Rolling message schedule: w[t % 16] holds W[t] once round t starts.
    let mut w = [0u64; 16];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*bytes);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (t, &k) in K.iter().enumerate() {
        if t >= 16 {
            // W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]; W[t-16] is the slot being
            // overwritten. `t` is the round number, not data.
            let w2 = w[(t - 2) % 16];
            let w15 = w[(t - 15) % 16];
            let s1 = w2.rotate_right(19) ^ w2.rotate_right(61) ^ (w2 >> 6);
            let s0 = w15.rotate_right(1) ^ w15.rotate_right(8) ^ (w15 >> 7);
            w[t % 16] = w[t % 16]
                .wrapping_add(s1)
                .wrapping_add(w[(t - 7) % 16])
                .wrapping_add(s0);
        }
        let big_s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(k)
            .wrapping_add(w[t % 16]);
        let big_s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = big_s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// Streaming SHA-512 hasher.
///
/// ```
/// use kin_crypto::sha512::{Sha512, sha512};
/// let mut h = Sha512::new();
/// h.update(b"ab");
/// h.update(b"c");
/// assert_eq!(h.finalize(), sha512(b"abc"));
/// ```
///
/// Ed25519 hashes secret material with it, so the state is wiped on drop.
#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    /// Pending input, always shorter than one block between calls.
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
    /// Total message length in bytes. A u64 byte count covers messages up to 2^64 - 1 bytes;
    /// the 128-bit bit length needed for padding is formed from it in `finalize`.
    len: u64,
}

impl core::fmt::Debug for Sha512 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Don't print the state: it may be derived from a secret key.
        f.debug_struct("Sha512").finish_non_exhaustive()
    }
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    /// Starts a new hash.
    pub fn new() -> Self {
        Self {
            state: H0,
            buf: [0; BLOCK_LEN],
            buf_len: 0,
            len: 0,
        }
    }

    /// Absorbs more input. Can be called any number of times.
    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);

        // Top up a partially filled buffer first.
        if self.buf_len > 0 {
            let take = (BLOCK_LEN - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < BLOCK_LEN {
                return;
            }
            compress(&mut self.state, &self.buf);
            self.buf_len = 0;
        }

        // Whole blocks straight from the input.
        let (blocks, rest) = data.as_chunks::<BLOCK_LEN>();
        for block in blocks {
            compress(&mut self.state, block);
        }

        // Keep the tail for later.
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    /// Pads the message, processes the final block(s) and returns the 64-byte digest.
    pub fn finalize(mut self) -> [u8; OUT_LEN] {
        // Padding (FIPS 180-4 §5.1.2): 0x80, zeros, then the 128-bit big-endian bit length in
        // the last 16 bytes of a block. If fewer than 17 bytes are free after the data, the
        // padding spills into one extra block.
        let n = self.buf_len;
        self.buf[n] = 0x80;
        self.buf[n + 1..].fill(0);
        if n + 1 > BLOCK_LEN - 16 {
            compress(&mut self.state, &self.buf);
            self.buf.fill(0);
        }
        let bits_hi = self.len >> 61;
        let bits_lo = self.len << 3;
        self.buf[BLOCK_LEN - 16..BLOCK_LEN - 8].copy_from_slice(&bits_hi.to_be_bytes());
        self.buf[BLOCK_LEN - 8..].copy_from_slice(&bits_lo.to_be_bytes());
        compress(&mut self.state, &self.buf);

        let mut out = [0u8; OUT_LEN];
        for (bytes, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.state.iter()) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        out
        // `self` is dropped here, which wipes the state and buffer.
    }
}

impl Drop for Sha512 {
    fn drop(&mut self) {
        for w in self.state.iter_mut() {
            *w = 0;
        }
        core::hint::black_box(&mut self.state);
        crate::util::zeroize(&mut self.buf);
    }
}

/// One-shot SHA-512.
pub fn sha512(data: &[u8]) -> [u8; OUT_LEN] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 180-4 example "abc" (NIST CSRC examples, SHA512.pdf).
    #[test]
    fn abc() {
        let d = sha512(b"abc");
        assert_eq!(d[..8], [0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba]);
        assert_eq!(d[56..], [0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f]);
    }
}
