//! Bounded request and sealed value framing.
#![no_main]
use kin_net::mailbox::{Request, decode, parse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let _ = parse(input);
    match decode(input) {
        Ok(Request::Deposit(token, env)) => {
            assert_eq!(token, &input[3..3 + token.len()]);
            assert_eq!(env.bytes, &input[3 + token.len()..]);
        }
        Ok(Request::Pickup(_) | Request::Ack(_)) => assert_eq!(input.len(), 33),
        Err(_) => {}
    }
});
