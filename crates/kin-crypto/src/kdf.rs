//! HMAC-BLAKE2s and the HKDF of the Noise Protocol Framework.
//!
//! Noise (rev 34, §4.3) defines its key derivation with HMAC rather than with BLAKE2s's own
//! keyed mode. With `HASH = BLAKE2s`, `HASHLEN = 32` and `BLOCKLEN = 64`:
//!
//! ```text
//! HMAC-HASH(key, data) = HASH((K ^ opad) || HASH((K ^ ipad) || data))      (RFC 2104)
//!
//! HKDF(chaining_key, input_key_material, n):
//!     temp_key = HMAC-HASH(chaining_key, input_key_material)
//!     output1  = HMAC-HASH(temp_key, 0x01)
//!     output2  = HMAC-HASH(temp_key, output1 || 0x02)
//!     output3  = HMAC-HASH(temp_key, output2 || 0x03)      (only when n = 3)
//! ```
//!
//! WireGuard uses the same construction, so the output matches any Noise implementation of
//! the `BLAKE2s` hash suite.

use crate::blake2s::{BLOCK_LEN, Blake2s, OUT_LEN, blake2s};
use crate::util::zeroize;

/// Inner padding byte of HMAC (RFC 2104 §2).
const IPAD: u8 = 0x36;
/// Outer padding byte of HMAC (RFC 2104 §2).
const OPAD: u8 = 0x5c;

/// HMAC-BLAKE2s (RFC 2104 with B = 64, L = 32) over the concatenation of `data`'s parts.
///
/// Taking the message as parts lets callers MAC `a || b` without a scratch buffer (Noise
/// needs `output1 || 0x02`). A `key` of any length is accepted: per RFC 2104 a key longer
/// than the 64-byte block is first hashed to 32 bytes, and every key is then zero-padded
/// to 64 bytes. (Noise only ever uses 32-byte keys here.)
pub fn hmac_blake2s(key: &[u8], data: &[&[u8]]) -> [u8; 32] {
    // K: the key, zero-padded to one block (hashed first if it is longer than a block).
    let mut k = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let mut hashed = blake2s(key);
        k[..OUT_LEN].copy_from_slice(&hashed);
        zeroize(&mut hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    // `pad` holds K ^ ipad, then is turned into K ^ opad by xoring with ipad ^ opad.
    let mut pad = k;
    for b in pad.iter_mut() {
        *b ^= IPAD;
    }
    let mut inner = Blake2s::new(OUT_LEN);
    inner.update(&pad);
    for part in data {
        inner.update(part);
    }
    let mut inner_hash = [0u8; OUT_LEN];
    inner.finalize(&mut inner_hash);

    for b in pad.iter_mut() {
        *b ^= IPAD ^ OPAD;
    }
    let mut outer = Blake2s::new(OUT_LEN);
    outer.update(&pad);
    outer.update(&inner_hash);
    let mut out = [0u8; OUT_LEN];
    outer.finalize(&mut out);

    zeroize(&mut k);
    zeroize(&mut pad);
    zeroize(&mut inner_hash);
    out
}

/// Noise `HKDF(chaining_key, ikm, 2)`: returns `(output1, output2)`.
///
/// In a Noise handshake `output1` becomes the new chaining key and `output2` a cipher key
/// (or, in `Split()`, the two transport keys).
pub fn hkdf2(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut temp_key = hmac_blake2s(chaining_key, &[ikm]);
    let out1 = hmac_blake2s(&temp_key, &[&[0x01]]);
    let out2 = hmac_blake2s(&temp_key, &[&out1, &[0x02]]);
    zeroize(&mut temp_key);
    (out1, out2)
}

/// Noise `HKDF(chaining_key, ikm, 3)`: returns `(output1, output2, output3)`.
///
/// Used by `MixKeyAndHash()` (pre-shared keys). The first two outputs equal those of
/// [`hkdf2`] for the same inputs.
pub fn hkdf3(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut temp_key = hmac_blake2s(chaining_key, &[ikm]);
    let out1 = hmac_blake2s(&temp_key, &[&[0x01]]);
    let out2 = hmac_blake2s(&temp_key, &[&out1, &[0x02]]);
    let out3 = hmac_blake2s(&temp_key, &[&out2, &[0x03]]);
    zeroize(&mut temp_key);
    (out1, out2, out3)
}
