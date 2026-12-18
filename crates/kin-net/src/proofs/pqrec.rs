//! Post-quantum DHT records (`pqrec.rs`): the pq-dest and pq-area decoders.

use crate::pqrec::{DEST_LEN, MAX_BOUNDARIES, area_len, parse_area, parse_dest};

/// Any input up to one byte longer than a pq-dest: no panic; a parsed one is exactly
/// [`DEST_LEN`] bytes and its signed part is everything before the two signatures.
#[kani::proof]
fn pq_dest_any() {
    const N: usize = DEST_LEN + 1;
    let buf: [u8; N] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= N);
    if let Ok(d) = parse_dest(&buf[..n]) {
        assert_eq!(n, DEST_LEN);
        assert_eq!(d.signed.len(), DEST_LEN - 64 - crate::pqrec::DSA_SIG_LEN);
    }
}

/// Any input up to one byte longer than the largest pq-area: no panic; a parsed one lists
/// 1..=32 boundaries and is exactly as long as that count says.
#[kani::proof]
#[kani::unwind(34)]
fn pq_area_any() {
    const N: usize = area_len(MAX_BOUNDARIES) + 1;
    let buf: [u8; N] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= N);
    if let Ok(a) = parse_area(&buf[..n]) {
        assert!(!a.boundaries.is_empty() && a.boundaries.len() <= MAX_BOUNDARIES);
        assert_eq!(n, area_len(a.boundaries.len()));
    }
}
