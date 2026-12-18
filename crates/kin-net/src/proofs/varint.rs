//! Varints (`wire/varint.rs`).

use crate::wire::{Error, varint};

/// Any 0–9 input bytes: `decode` does not panic, reads only the announced length, and
/// re-encoding the value with that length gives the same bytes back.
#[kani::proof]
#[kani::unwind(10)]
fn decode_any() {
    let buf: [u8; 9] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    let input = &buf[..n];
    match varint::decode(input) {
        Ok((value, len)) => {
            assert!(len == 1 || len == 2 || len == 4 || len == 8);
            assert!(len <= n);
            assert!(value <= varint::MAX);
            let mut out = [0u8; 8];
            assert_eq!(varint::encode_with_len(value, len, &mut out), Ok(len));
            assert_eq!(&out[..len], &input[..len]);
        }
        Err(e) => {
            assert_eq!(e, Error::UnexpectedEnd);
            assert!(n == 0 || n < 1usize << (input[0] >> 6));
        }
    }
}

/// Any value: `encode` writes the shortest form, and `decode` gives it back.
#[kani::proof]
#[kani::unwind(10)]
fn encode_round_trip() {
    let value: u64 = kani::any();
    let mut buf = [0u8; 8];
    match varint::encode(value, &mut buf) {
        Ok(len) => {
            assert!(value <= varint::MAX);
            assert_eq!(len, varint::encoded_len(value));
            assert_eq!(varint::decode(&buf[..len]), Ok((value, len)));
            // Shortest form: one size down would not hold it.
            if len > 1 {
                assert!(value >= 1u64 << (8 * (len / 2) as u32 - 2));
            }
        }
        Err(e) => {
            assert_eq!(e, Error::ValueTooLarge);
            assert!(value > varint::MAX);
        }
    }
}
