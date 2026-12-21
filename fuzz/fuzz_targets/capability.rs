//! Check token framing. Signatures and permissions are outside the codec.
#![no_main]

use kin_net::wire::capability::{Link, MAX_LEN, MAX_LINKS, decode, encode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let mut slots = [Link::EMPTY; MAX_LINKS];
    if let Ok(links) = decode(input, &mut slots) {
        let mut out = [0; MAX_LEN];
        let n = encode(links, &mut out).unwrap();
        assert_eq!(input, &out[..n]);
    }
});
