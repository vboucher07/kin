//! A whole node (relay build; a boundary, with a backbone interface) fed packets from the
//! network. Node A is the target; node B is an honest peer that connects to A and keeps a
//! stream busy. The script mixes three attackers:
//! raw packets from anyone on any interface, B's genuine packets corrupted in flight (so the
//! handshake and AEAD paths see near-valid input), and genuine traffic delivered unchanged (so
//! A gets real sessions to attack).
#![no_main]

use kin_net::area::AreaCert;
use kin_net::identity::Identity;
use kin_net::node::{AREA_BACKBONE, Event, IfaceParams, NodeConfig, SessionId, StdNode};
use kin_net::rng::Rng;
use kin_net::time::Instant;
use libfuzzer_sys::fuzz_target;

struct XorShift(u64);

impl Rng for XorShift {
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            *b = (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
        }
    }
}

type N = StdNode<XorShift>;

/// A's peer ID for B, and B's for A.
const B_ON_A: u16 = 1;
const A_ON_B: u16 = 0;

struct World {
    a: Box<N>,
    b: Box<N>,
    now: u64,
    buf: Vec<u8>,
    b_session: Option<SessionId>,
    b_stream: Option<u64>,
}

impl World {
    fn new() -> World {
        let cfg = NodeConfig::new();
        let mut a = N::new_std(Identity::from_seed(&[1; 32]), XorShift(1), cfg);
        let b = N::new_std(Identity::from_seed(&[2; 32]), XorShift(2), cfg);
        // A is also a boundary (M5): interface 3 is a backbone one, so raw packets there take
        // the area paths (scope checks, kin.area certificates).
        a.set_interface(
            3,
            IfaceParams {
                area: AREA_BACKBONE,
                ..IfaceParams::DEFAULT
            },
        )
        .unwrap();
        let area_key = Identity::from_seed(&[3; 32]);
        let cert = AreaCert::issue(&area_key, &a.identity().public_key(), u32::MAX);
        let _ = a.set_area_cert(Instant(0), &cert, 0, &[]);
        let d = a.add_destination("fuzz.app").unwrap();
        let _ = a.set_destination_global(d, true);
        a.announce(Instant(0), d, b"hi").unwrap();
        let addr = a.destination_address(d).unwrap();
        let mut w = World {
            a,
            b,
            now: 0,
            buf: vec![0u8; 2048],
            b_session: None,
            b_stream: None,
        };
        // B hears A's announce, then connects.
        w.a_to_b();
        w.b_session = w.b.connect(Instant(0), &addr).ok();
        w
    }

    /// Delivers everything A wants to send to B, unchanged.
    fn a_to_b(&mut self) {
        let now = Instant(self.now);
        while let Some(t) = self.a.poll_transmit(now, &mut self.buf) {
            let mut p = self.buf[..t.len].to_vec();
            self.b.handle_packet(now, 0, A_ON_B, &mut p);
        }
    }

    /// B's next packet to A, with up to two bytes flipped (`flip` 0 leaves it intact).
    fn b_to_a(&mut self, pos: u8, flip: u8) {
        let now = Instant(self.now);
        if let Some(t) = self.b.poll_transmit(now, &mut self.buf) {
            let mut p = self.buf[..t.len].to_vec();
            if !p.is_empty() {
                let i = usize::from(pos) % p.len();
                p[i] ^= flip;
            }
            self.a.handle_packet(now, 0, B_ON_A, &mut p);
        }
    }

    fn tick(&mut self, ms: u64) {
        self.now += ms * 1000 + 1;
        let now = Instant(self.now);
        for n in [&mut self.a, &mut self.b] {
            if n.poll_timeout().is_some_and(|t| t <= now) {
                n.handle_timeout(now);
            }
        }
    }

    /// Both apps react to their events: B keeps writing on one stream, A reads what arrives.
    fn apps(&mut self) {
        while let Some(ev) = self.b.poll_event() {
            if let Event::SessionUp(id) = ev {
                self.b_session = Some(id);
                self.b_stream = self.b.open_stream(id).ok();
            }
        }
        if let (Some(id), Some(s)) = (self.b_session, self.b_stream) {
            let _ = self.b.stream_write(id, s, &[0x5a; 300]);
        }
        let mut read = Vec::new();
        while let Some(ev) = self.a.poll_event() {
            match ev {
                Event::StreamOpened(id, s) => read.push((id, s)),
                Event::StreamReadable(id) => {
                    for s in 0..8 {
                        read.push((id, s));
                    }
                }
                _ => {}
            }
        }
        for (id, s) in read {
            while let Ok(r) = self.a.stream_read(id, s, &mut self.buf) {
                if r.len == 0 {
                    break;
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut w = World::new();
    let mut script = data;
    let mut drop = vec![0u8; 2048];
    while let [ctrl, rest @ ..] = script {
        script = rest;
        let arg = ctrl >> 2;
        match ctrl & 3 {
            // A raw packet from peer `arg` on interface `arg % 4`.
            0 => {
                let Some((&len, rest)) = script.split_first() else {
                    break;
                };
                let len = usize::from(len).min(rest.len());
                let (p, rest) = rest.split_at(len);
                script = rest;
                let mut p = p.to_vec();
                w.a.handle_packet(Instant(w.now), arg % 4, u16::from(arg), &mut p);
            }
            // Time passes.
            1 => w.tick(u64::from(arg) * u64::from(arg)),
            // B's next packet, corrupted (or not, for flip 0).
            2 => {
                let [pos, flip, rest @ ..] = script else {
                    break;
                };
                script = rest;
                w.b_to_a(*pos, *flip);
            }
            // A's packets reach B; then A sends whatever it still has into the void.
            _ => {
                w.a_to_b();
                if arg & 1 == 1 {
                    while w.a.poll_transmit(Instant(w.now), &mut drop).is_some() {}
                }
            }
        }
        w.apps();
    }
});
