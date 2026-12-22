//! All complete request sizes including the maximum token and value.
use crate::mailbox::{MAX_BOX, Request, decode};

#[kani::proof]
#[kani::unwind(35)]
fn request_any() {
    let bytes: [u8; 3 + 1024 + MAX_BOX] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= bytes.len());
    match decode(&bytes[..n]) {
        Ok(Request::Deposit(token, env)) => {
            assert!(!token.is_empty() && token.len() <= 1024);
            assert!((173..=MAX_BOX).contains(&env.bytes.len()));
            assert_eq!(3 + token.len() + env.bytes.len(), n);
        }
        Ok(Request::Pickup(_) | Request::Ack(_)) => assert_eq!(n, 33),
        Err(_) => {}
    }
}
