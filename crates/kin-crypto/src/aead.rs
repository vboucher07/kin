//! ChaCha20-Poly1305 AEAD, as specified in RFC 8439 §2.8 (`AEAD_CHACHA20_POLY1305`).
//!
//! Construction, for a key `K` and a 96-bit nonce `N`:
//!
//! 1. The one-time Poly1305 key is the first 32 bytes of ChaCha20 block 0 under (`K`, `N`)
//!    (RFC 8439 §2.6). The other 32 bytes of that block are discarded.
//! 2. The plaintext is encrypted with ChaCha20 under (`K`, `N`) starting at block counter 1.
//! 3. The tag is Poly1305 over
//!    `aad || pad16 || ciphertext || pad16 || le64(len(aad)) || le64(len(ciphertext))`,
//!    where `pad16` is 0–15 zero bytes up to a multiple of 16.
//!
//! The tag always covers the *ciphertext*, so [`open_in_place`] checks it before decrypting and
//! never exposes unauthenticated plaintext.
//!
//! **A (key, nonce) pair must never be used twice.** Reuse reveals the XOR of the two plaintexts
//! and lets an attacker forge tags. In retirust the nonce is the per-direction packet number,
//! encoded with [`noise_nonce`].

use crate::chacha20::ChaCha20;
use crate::poly1305::Poly1305;
use crate::util::{ct_eq, zeroize};

/// Key length in bytes.
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// Tag length in bytes.
pub const TAG_LEN: usize = 16;

/// Authentication failed: the ciphertext, associated data, nonce or tag was wrong (or the key).
/// Deliberately carries no detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadError;

impl core::fmt::Display for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AEAD authentication failed")
    }
}

/// Builds the cipher positioned at block 1 and the MAC keyed from block 0 (steps 1 and 2 above).
fn setup(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN]) -> (ChaCha20, Poly1305) {
    let mut cipher = ChaCha20::new(key, nonce, 0);
    // Running the keystream over 64 zero bytes yields block 0 and leaves the counter at 1.
    let mut block0 = [0u8; 64];
    cipher.apply_keystream(&mut block0);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    let mac = Poly1305::new(&otk);
    zeroize(&mut block0);
    zeroize(&mut otk);
    (cipher, mac)
}

/// Feeds the zero padding that brings a field of length `len` to a multiple of 16 bytes.
fn pad16(mac: &mut Poly1305, len: usize) {
    const ZEROS: [u8; 16] = [0; 16];
    mac.update(&ZEROS[..(16 - len % 16) % 16]);
}

/// Computes the tag over `aad` and the ciphertext `ct` (step 3 above).
fn compute_tag(mut mac: Poly1305, aad: &[u8], ct: &[u8]) -> [u8; TAG_LEN] {
    mac.update(aad);
    pad16(&mut mac, aad.len());
    mac.update(ct);
    pad16(&mut mac, ct.len());
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ct.len() as u64).to_le_bytes());
    mac.finalize()
}

/// Encrypts `buf` in place and returns the 16-byte tag over `aad` and the ciphertext.
///
/// # Panics
/// If `buf` is longer than the cipher can encrypt under one nonce (about 256 GiB).
pub fn seal_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; TAG_LEN] {
    let (mut cipher, mac) = setup(key, nonce);
    cipher.apply_keystream(buf);
    compute_tag(mac, aad, buf)
}

/// Verifies `tag` over `aad` and the ciphertext in `buf`, then decrypts `buf` in place.
///
/// The tag is compared in constant time. On failure nothing is decrypted, `buf` is overwritten
/// with zeros (so a caller that ignores the error cannot act on the data) and [`AeadError`] is
/// returned.
pub fn open_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), AeadError> {
    let (mut cipher, mac) = setup(key, nonce);
    let mut expected = compute_tag(mac, aad, buf);
    let ok = ct_eq(&expected, tag);
    zeroize(&mut expected);
    if !ok {
        zeroize(buf);
        return Err(AeadError);
    }
    cipher.apply_keystream(buf);
    Ok(())
}

/// Noise nonce encoding: 4 zero bytes || little-endian u64 counter.
///
/// This is how the Noise Protocol Framework (§5.1, `ChaChaPoly`) turns its 64-bit message counter
/// into the 96-bit RFC 8439 nonce, and what retirust uses with the packet number.
pub fn noise_nonce(counter: u64) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}
