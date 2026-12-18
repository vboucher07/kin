//! The DHT's type-5 envelope and RPC parsers, the locator parser and checks, and a live DHT node
//! fed the same bytes (addressed to it, so they get past the header). Parsers must return an
//! error, never panic; what parses must re-encode to the same bytes.
#![no_main]

use kin_net::dht::record::AreaVerifier;
use kin_net::dht::record::{parse_locator, verify_record};
use kin_net::dht::wire::{MAX_ENVELOPE, parse_envelope, parse_message, write_message};
use kin_net::dht::{AreaId, Dht, DhtConfig, DhtId};
use kin_net::identity::Identity;
use kin_net::rng::Rng;
use kin_net::time::Instant;
use libfuzzer_sys::fuzz_target;

struct Counter(u64);

impl Rng for Counter {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 33) as u8;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(env) = parse_envelope(data)
        && let Ok(msg) = parse_message(env.body)
    {
        let mut buf = [0u8; MAX_ENVELOPE];
        let n = write_message(&mut buf, &env.to, &env.from, &msg).expect("re-encodes");
        // Same bytes, except the hop count (written as 0).
        assert_eq!(&buf[2..n], &data[2..]);
    }
    let _ = parse_locator(data);
    for kind in 0..3 {
        let _ = verify_record(
            &AreaVerifier::default(),
            kind,
            &DhtId([0; 16]),
            data,
            1_800_000_000,
            7200,
        );
    }

    let id = Identity::from_seed(&[1; 32]);
    let peer = Identity::from_seed(&[2; 32]);
    let mut rng = Counter(7);
    let mut dht = Dht::new(
        id.public_key(),
        AreaId([1; 8]),
        DhtConfig::default(),
        AreaVerifier::default(),
        Instant(0),
        1_800_000_000,
    );
    dht.add_contact(&peer.public_key(), AreaId([2; 8]), 1, Instant(0));
    // A lookup in flight, so responses can match a request ID.
    dht.find_value(Instant(0), &mut rng, 0, DhtId([3; 16]));
    let mut p = data.to_vec();
    if p.len() >= 26 {
        p[10..26].copy_from_slice(&dht.contact().id.0);
    }
    for (t, pkt) in [(1u64, data), (2, &p[..])] {
        dht.handle_packet(Instant::from_ms(t), 1, pkt, &id, &mut rng);
    }
    dht.handle_timeout(Instant::from_ms(10_000), &id, &mut rng);
    while dht.poll_transmit().is_some() {}
    while dht.poll_event().is_some() {}
});
