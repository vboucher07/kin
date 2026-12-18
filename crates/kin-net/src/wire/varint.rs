//! QUIC-style variable-length integers (RFC 9000 §16).
//!
//! The two most significant bits of the first byte give the total length; the remaining
//! bits hold the value in network (big-endian) byte order:
//!
//! | prefix | length | usable bits | max value            |
//! |--------|--------|-------------|----------------------|
//! | `00`   | 1 B    | 6           | 63                   |
//! | `01`   | 2 B    | 14          | 16 383               |
//! | `10`   | 4 B    | 30          | 1 073 741 823        |
//! | `11`   | 8 B    | 62          | 2^62 − 1             |
//!
//! [`encode`] always picks the shortest form. [`decode`] accepts any well-formed encoding,
//! including non-minimal ones (e.g. `0x40 0x05` for 5), exactly as QUIC does: a sender may
//! deliberately use a longer form, for instance to patch a length in place later.

use super::Error;

/// Largest value a varint can carry: 2^62 − 1.
pub const MAX: u64 = (1 << 62) - 1;

/// Number of bytes [`encode`] uses for `value` (1, 2, 4 or 8).
///
/// Values above [`MAX`] report 8, but [`encode`] rejects them.
pub const fn encoded_len(value: u64) -> usize {
    if value < (1 << 6) {
        1
    } else if value < (1 << 14) {
        2
    } else if value < (1 << 30) {
        4
    } else {
        8
    }
}

/// Encodes `value` in its shortest form at the start of `buf` and returns the bytes written.
///
/// Errors: [`Error::ValueTooLarge`] if `value > MAX`, [`Error::BufferTooSmall`] if `buf` is
/// shorter than [`encoded_len`]`(value)`.
pub fn encode(value: u64, buf: &mut [u8]) -> Result<usize, Error> {
    encode_with_len(value, encoded_len(value), buf)
}

/// Encodes `value` using exactly `len` bytes (1, 2, 4 or 8), even if a shorter form exists.
///
/// Useful to reserve a fixed-size field and fill it in later. Errors:
/// [`Error::Malformed`] for a `len` other than 1/2/4/8, [`Error::ValueTooLarge`] if `value`
/// doesn't fit in `len` bytes, [`Error::BufferTooSmall`] if `buf` is too short.
pub fn encode_with_len(value: u64, len: usize, buf: &mut [u8]) -> Result<usize, Error> {
    let prefix: u8 = match len {
        1 => 0b00,
        2 => 0b01,
        4 => 0b10,
        8 => 0b11,
        _ => return Err(Error::Malformed),
    };
    // 6, 14, 30 or 62 usable bits.
    let usable_bits = 8 * len as u32 - 2;
    if value >> usable_bits != 0 {
        return Err(Error::ValueTooLarge);
    }
    let dst = buf.get_mut(..len).ok_or(Error::BufferTooSmall)?;
    // Big-endian: the low byte of `value` goes last.
    let be = value.to_be_bytes();
    dst.copy_from_slice(&be[8 - len..]);
    dst[0] |= prefix << 6;
    Ok(len)
}

/// Decodes a varint from the start of `buf`, returning `(value, bytes used)`.
///
/// Errors: [`Error::UnexpectedEnd`] if `buf` is empty or shorter than the length announced
/// by the prefix. Every complete encoding is accepted.
pub fn decode(buf: &[u8]) -> Result<(u64, usize), Error> {
    let &first = buf.first().ok_or(Error::UnexpectedEnd)?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(..len).ok_or(Error::UnexpectedEnd)?;
    // Right-aligned in a big-endian u64, prefix bits cleared: no loop, so the Kani proofs
    // (docs/proofs/README.md) don't unroll one for every varint they decode.
    let mut be = [0u8; 8];
    be[8 - len..].copy_from_slice(bytes);
    be[8 - len] &= 0x3f;
    Ok((u64::from_be_bytes(be), len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(v: u64, expected_len: usize) {
        let mut buf = [0u8; 8];
        assert_eq!(encoded_len(v), expected_len, "len of {v}");
        assert_eq!(encode(v, &mut buf), Ok(expected_len));
        assert_eq!(decode(&buf[..expected_len]), Ok((v, expected_len)));
        // Every shorter buffer must fail on both sides.
        for n in 0..expected_len {
            assert_eq!(decode(&buf[..n]), Err(Error::UnexpectedEnd));
            assert_eq!(encode(v, &mut [0u8; 8][..n]), Err(Error::BufferTooSmall));
        }
    }

    #[test]
    fn boundaries() {
        round_trip(0, 1);
        round_trip(63, 1);
        round_trip(64, 2);
        round_trip(16_383, 2);
        round_trip(16_384, 4);
        round_trip((1 << 30) - 1, 4);
        round_trip(1 << 30, 8);
        round_trip(MAX, 8);
    }

    #[test]
    fn too_large() {
        let mut buf = [0u8; 8];
        assert_eq!(encode(MAX + 1, &mut buf), Err(Error::ValueTooLarge));
        assert_eq!(encode(u64::MAX, &mut buf), Err(Error::ValueTooLarge));
        assert_eq!(encode_with_len(64, 1, &mut buf), Err(Error::ValueTooLarge));
        assert_eq!(encode_with_len(1, 3, &mut buf), Err(Error::Malformed));
    }

    /// The examples from RFC 9000 §A.1.
    #[test]
    fn rfc9000_examples() {
        let cases: [(&[u8], u64); 4] = [
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
        ];
        for (bytes, value) in cases {
            assert_eq!(decode(bytes), Ok((value, bytes.len())));
            let mut buf = [0u8; 8];
            let n = encode(value, &mut buf).unwrap();
            assert_eq!(&buf[..n], bytes);
        }
        // Non-minimal encoding of 37, accepted.
        assert_eq!(decode(&[0x40, 0x25]), Ok((37, 2)));
    }

    #[test]
    fn non_minimal_round_trip() {
        let mut buf = [0u8; 8];
        for len in [1, 2, 4, 8] {
            assert_eq!(encode_with_len(5, len, &mut buf), Ok(len));
            assert_eq!(decode(&buf), Ok((5, len)));
        }
    }

    #[test]
    fn trailing_bytes_ignored() {
        assert_eq!(decode(&[0x25, 0xff, 0xff]), Ok((37, 1)));
    }
}
