//! DHT envelopes, messages and locator records (`dht/wire.rs`, `dht/record.rs`).

use crate::dht::record::{
    EntryRef, MAX_LOCATOR_ENTRIES, build_locator, locator_len, parse_locator,
};
use crate::dht::wire::{HEADER_LEN, parse_envelope, parse_message, write_message};

/// Envelope header plus a message body of up to 130 bytes (every fixed-size message, a
/// NODES list of up to five contacts, and short records): no panic, and a parsed message
/// writes back to the same bytes, but for the hop count, which a sender always starts at 0.
#[kani::proof]
#[kani::unwind(182)]
fn envelope_and_message_any() {
    const N: usize = HEADER_LEN + 130;
    let buf: [u8; N] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= N);
    let input = &buf[..n];
    let Ok(env) = parse_envelope(input) else {
        return;
    };
    assert_eq!(env.body.len() + HEADER_LEN, n);
    let Ok(msg) = parse_message(env.body) else {
        return;
    };
    let mut out = [0u8; N];
    let len = write_message(&mut out, &env.to, &env.from, &msg).expect("a parsed message writes");
    assert_eq!(len, n);
    assert_eq!(out[0], input[0]);
    assert_eq!(out[1], 0);
    assert_eq!(&out[2..len], &input[2..]);
}

/// Locator records of up to 160 bytes (one entry with a certificate of up to 85 bytes, or an
/// announce of that size): no panic, and a parsed locator re-encodes to at most `n` bytes. Not
/// exactly `n`: like QUIC, the core accepts length varints longer than needed (`wire::varint`),
/// so only minimal input re-encodes to the same length.
#[kani::proof]
#[kani::unwind(12)]
fn locator_any() {
    const N: usize = 160;
    let buf: [u8; N] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= N);
    if let Ok(loc) = parse_locator(&buf[..n]) {
        assert!(!loc.entries.is_empty() && loc.entries.len() <= MAX_LOCATOR_ENTRIES);
        assert!(locator_len(loc.announce, &loc.entries) <= n);
    }
}

/// A locator built from an `A`-byte announce and a `C`-byte certificate (any bytes), any time
/// and any signature parses back to the same parts. Lengths are fixed per proof: symbolic
/// lengths that size an allocation run out of memory.
fn locator_round_trip<const A: usize, const C: usize>() {
    let ann: [u8; A] = kani::any();
    let cert: [u8; C] = kani::any();
    let signature: [u8; crate::wire::packet::SIGNATURE_LEN] = kani::any();
    let entry = EntryRef {
        cert: &cert,
        published_at: kani::any(),
        signature: &signature,
    };
    let out = build_locator(&ann, &[entry]).expect("one entry builds");
    let loc = parse_locator(&out).expect("a built locator parses");
    assert_eq!(loc.announce, &ann[..]);
    assert_eq!(loc.entries.len(), 1);
    let got = loc.entries[0];
    assert_eq!(got.cert, &cert[..]);
    assert_eq!(got.published_at, entry.published_at);
    // One symbolic index covers every byte of the 64-byte signature without a 64-step memcmp.
    let i: usize = kani::any();
    kani::assume(i < signature.len());
    assert_eq!(got.signature[i], signature[i]);
}

/// An empty announce and certificate.
#[kani::proof]
#[kani::unwind(12)]
fn locator_round_trip_empty() {
    locator_round_trip::<0, 0>();
}

/// A 4-byte announce and certificate.
#[kani::proof]
#[kani::unwind(12)]
fn locator_round_trip_short() {
    locator_round_trip::<4, 4>();
}
