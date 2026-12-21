//! Bounded framing and byte preservation for the shortest complete grant.
use crate::wire::Error;
use crate::wire::capability::{Link, decode, encode};

// Accept even malformed resources here to overapproximate the framing layer.
// Scope syntax has separate unit and fuzz tests.
impl<'a> Link<'a> {
    #[allow(dead_code)]
    fn accept_fields(&self) -> Result<(), Error> {
        Ok(())
    }
}

#[kani::proof]
#[kani::stub(Link::check, Link::accept_fields)]
#[kani::unwind(7)]
fn token_any() {
    let buf: [u8; 184] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    let mut slots = [Link::EMPTY; 1];
    if let Ok(links) = decode(&buf[..n], &mut slots) {
        assert_eq!(links.len(), 1);
        assert_eq!(n, 184);
        assert_eq!(links[0].resource.len(), 7);
        let mut out = [0; 184];
        assert!(matches!(encode(&[links[0]], &mut out), Ok(m) if m == n));
        let index: usize = kani::any();
        if index < n {
            assert_eq!(out[index], buf[index]);
        }
    }
}
